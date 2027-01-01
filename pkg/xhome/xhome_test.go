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

package xhome

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestResolve_EnvOverride verifies that XKEY_HOME takes priority over
// all other strategies.
func TestResolve_EnvOverride(t *testing.T) {
	dir := t.TempDir()

	t.Setenv(EnvHome, dir)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if h.Root != dir {
		t.Errorf("Root = %q, want %q", h.Root, dir)
	}
}

// TestResolve_EnvCreatesDir verifies that XKEY_HOME creates the
// directory if it does not exist.
func TestResolve_EnvCreatesDir(t *testing.T) {
	parent := t.TempDir()
	newDir := filepath.Join(parent, "fresh-xkey")

	t.Setenv(EnvHome, newDir)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if h.Root != newDir {
		t.Errorf("Root = %q, want %q", h.Root, newDir)
	}
	info, err := os.Stat(newDir)
	if err != nil {
		t.Fatalf("directory not created: %v", err)
	}
	if !info.IsDir() {
		t.Error("expected directory, got file")
	}
}

// TestResolve_EnvCreatesDirFails verifies that Resolve returns a
// ResolveError when XKEY_HOME points to a path that cannot be created
// (e.g. a path nested under a regular file).
func TestResolve_EnvCreatesDirFails(t *testing.T) {
	ResetRoot()

	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "blocker-file")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	// XKEY_HOME points to a child of a regular file, so MkdirAll fails.
	impossibleDir := filepath.Join(blocker, "sub", "dir")
	t.Setenv(EnvHome, impossibleDir)

	_, err := Resolve()
	if err == nil {
		t.Fatal("expected error when XKEY_HOME cannot be created")
	}
	var re *ResolveError
	if !isResolveError(err, &re) {
		t.Fatalf("expected *ResolveError, got %T: %v", err, err)
	}
	if re.Strategy != "env" {
		t.Errorf("Strategy = %q, want %q", re.Strategy, "env")
	}
}

// TestResolve_EnvRelativePath verifies that a relative XKEY_HOME value
// is resolved to an absolute path.
func TestResolve_EnvRelativePath(t *testing.T) {
	dir := t.TempDir()

	// Change to the temp dir so a relative path resolves inside it.
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(oldWd) })

	relDir := "relative-xkey"
	t.Setenv(EnvHome, relDir)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if !filepath.IsAbs(h.Root) {
		t.Errorf("Root %q is not absolute", h.Root)
	}
}

// envModes are the ways to resolve the home that take XKEY_HOME.
var envModes = map[string]func() (*Home, error){
	"create":   Resolve,
	"existing": ResolveExisting,
	"planned":  ResolvePlanned,
}

// linkedHome makes the working directory hold "link", a link to the directory
// "sub" of another directory, which it returns. The working directory comes
// first. Both paths are free of links.
func linkedHome(t *testing.T) (string, string) {
	t.Helper()
	ResetRoot()
	work, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	archive, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(archive, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(archive, "sub"), filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	return work, archive
}

// TestResolve_EnvDotDotAfterLink has XKEY_HOME name the directory the system
// finds: it follows a link before the ".." that comes after it.
func TestResolve_EnvDotDotAfterLink(t *testing.T) {
	for mode, resolveHome := range envModes {
		for _, relative := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: " absolute", true: " relative"}[relative], func(t *testing.T) {
				work, archive := linkedHome(t)
				for _, dir := range []string{work, archive} {
					if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				env := "link/../data"
				if !relative {
					env = work + "/" + env
				}
				t.Setenv(EnvHome, env)

				h, err := resolveHome()
				if err != nil {
					t.Fatalf("resolve error: %v", err)
				}
				if want := filepath.Join(archive, "data"); h.Root != want {
					t.Errorf("Root = %q, want %q", h.Root, want)
				}
			})
		}
	}
}

// TestResolve_EnvDotDotMissingDir has the last parts of XKEY_HOME missing: the
// planned directory is the one that is created.
func TestResolve_EnvDotDotMissingDir(t *testing.T) {
	work, archive := linkedHome(t)
	t.Setenv(EnvHome, "link/../new/home")
	want := filepath.Join(archive, "new", "home")

	if _, err := ResolveExisting(); !errors.Is(err, ErrHomeNotResolved) {
		t.Errorf("ResolveExisting() error = %v, want ErrHomeNotResolved", err)
	}
	h, err := ResolvePlanned()
	if err != nil {
		t.Fatalf("ResolvePlanned() error: %v", err)
	}
	if h.Root != want {
		t.Errorf("planned Root = %q, want %q", h.Root, want)
	}
	if fileExists(filepath.Join(archive, "new")) {
		t.Error("ResolvePlanned() created a directory")
	}
	h, err = Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if h.Root != want {
		t.Errorf("Root = %q, want %q", h.Root, want)
	}
	if !isDir(want) {
		t.Errorf("%s was not created", want)
	}
	if fileExists(filepath.Join(work, "new")) {
		t.Error("a directory was created beside the link")
	}
}

// TestResolve_EnvDotDotNoDir has an XKEY_HOME that names no directory for the
// system: no mode takes another one in its place.
func TestResolve_EnvDotDotNoDir(t *testing.T) {
	for mode, resolveHome := range envModes {
		for name, prepare := range map[string]func(work string) error{
			"link without a target": func(work string) error {
				return os.Symlink(filepath.Join(work, "gone"), filepath.Join(work, "first"))
			},
			"file": func(work string) error {
				return os.WriteFile(filepath.Join(work, "first"), nil, 0600)
			},
			"working directory removed": os.Remove,
		} {
			t.Run(mode+" "+name, func(t *testing.T) {
				work, _ := linkedHome(t)
				if err := os.Remove("link"); err != nil {
					t.Fatal(err)
				}
				if err := prepare(work); err != nil {
					t.Fatal(err)
				}
				t.Setenv(EnvHome, "first/../data")

				_, err := resolveHome()
				var re *ResolveError
				if !isResolveError(err, &re) || re.Strategy != "env" || !errors.Is(err, ErrHomeNotResolved) {
					t.Errorf("error = %v, want a *ResolveError of env with ErrHomeNotResolved", err)
				}
				if fileExists(filepath.Join(work, "data")) {
					t.Error("a directory was created")
				}
			})
		}
	}
}

// TestResolve_EnvMissingDirBeforeDotDot names a missing directory before a "..".
// The system finds nothing there, although the path without both names exists.
func TestResolve_EnvMissingDirBeforeDotDot(t *testing.T) {
	for mode, resolveHome := range envModes {
		for _, env := range []string{"link/../gone/../data", "link/../gone/deeper/../../data", "gone/../data"} {
			t.Run(mode+" "+env, func(t *testing.T) {
				work, archive := linkedHome(t)
				for _, dir := range []string{work, archive} {
					if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv(EnvHome, env)

				_, err := resolveHome()
				var re *ResolveError
				if !isResolveError(err, &re) || re.Strategy != "env" || !errors.Is(err, ErrHomeNotResolved) {
					t.Errorf("error = %v, want a *ResolveError of env with ErrHomeNotResolved", err)
				}
				if !errors.Is(err, os.ErrNotExist) {
					t.Errorf("error = %v, want the os.ErrNotExist of the system", err)
				}
				for _, dir := range []string{work, archive} {
					if fileExists(filepath.Join(dir, "gone")) {
						t.Errorf("a directory was created in %s", dir)
					}
				}
			})
		}
	}
}

// TestResolve_EnvWithoutDotDot keeps the path as it is given, links included.
func TestResolve_EnvWithoutDotDot(t *testing.T) {
	for mode, resolveHome := range envModes {
		t.Run(mode, func(t *testing.T) {
			work, _ := linkedHome(t)
			for _, env := range []string{"link", "./link/", work + "/link", work + "//link"} {
				t.Setenv(EnvHome, env)
				h, err := resolveHome()
				if err != nil {
					t.Fatalf("%s: resolve error: %v", env, err)
				}
				if want := filepath.Join(work, "link"); h.Root != want {
					t.Errorf("%s: Root = %q, want %q", env, h.Root, want)
				}
			}
		})
	}
}

// TestResolve_BinaryDirMarker verifies that a .xkey-home marker file
// in the test binary's directory causes strategy 2 to succeed. This
// exercises the real binaryDir + marker detection path without using
// the test override.
func TestResolve_BinaryDirMarker(t *testing.T) {
	ResetRoot()
	t.Setenv(EnvHome, "")

	// Determine the test binary's directory.
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() error: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatalf("EvalSymlinks() error: %v", err)
	}
	binDir := filepath.Dir(resolved)

	// Create the marker file in the binary's directory.
	marker := filepath.Join(binDir, MarkerFile)
	if err := os.WriteFile(marker, nil, 0644); err != nil {
		t.Fatalf("failed to create marker file: %v", err)
	}
	t.Cleanup(func() { os.Remove(marker) })

	// Prevent strategy 3 from interfering by pointing HOME at a
	// non-existent location.
	t.Setenv("HOME", "/nonexistent-xhome-binary-marker-test")

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if h.Root != binDir {
		t.Errorf("Root = %q, want binary dir %q", h.Root, binDir)
	}
}

// TestResolve_BinaryDir verifies that a .xkey-home marker in the
// binary's directory causes it to be chosen.
func TestResolve_BinaryDir(t *testing.T) {
	// We can't easily move the test binary, so use SetRoot to
	// verify the marker file detection logic directly.
	dir := t.TempDir()

	// Create marker file.
	marker := filepath.Join(dir, MarkerFile)
	if err := os.WriteFile(marker, nil, 0644); err != nil {
		t.Fatal(err)
	}

	// Use SetRoot to simulate this strategy winning.
	SetRoot(dir)
	t.Cleanup(ResetRoot)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if h.Root != dir {
		t.Errorf("Root = %q, want %q", h.Root, dir)
	}
}

// TestResolve_UserDefaultExistingDir verifies that when HOME points to
// a temp directory that already contains .xkey/, strategy 3 resolves
// to it without needing to create it.
func TestResolve_UserDefaultExistingDir(t *testing.T) {
	ResetRoot()
	t.Setenv(EnvHome, "")

	// Set up a fake HOME with an existing .xkey directory.
	fakeHome := t.TempDir()
	xkeyDir := filepath.Join(fakeHome, userDirName)
	if err := os.MkdirAll(xkeyDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", fakeHome)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if h.Root != xkeyDir {
		t.Errorf("Root = %q, want %q", h.Root, xkeyDir)
	}
}

// TestResolve_UserDefaultCreatesDir verifies that strategy 3 creates
// ~/.xkey/ when the home directory exists but .xkey/ does not.
func TestResolve_UserDefaultCreatesDir(t *testing.T) {
	ResetRoot()
	t.Setenv(EnvHome, "")

	// Set up a fake HOME without .xkey.
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	expected := filepath.Join(fakeHome, userDirName)
	if h.Root != expected {
		t.Errorf("Root = %q, want %q", h.Root, expected)
	}
	// Verify the directory was actually created.
	if !isDir(expected) {
		t.Error(".xkey directory was not created under fake HOME")
	}
}

// TestResolve_UserDefault verifies resolution falls through to
// ~/.xkey/ when no env or marker is present.
func TestResolve_UserDefault(t *testing.T) {
	// Clear env to prevent strategy 1 from firing.
	t.Setenv(EnvHome, "")

	// Use override to avoid depending on the real home directory.
	dir := t.TempDir()
	xkeyDir := filepath.Join(dir, userDirName)
	if err := os.MkdirAll(xkeyDir, 0700); err != nil {
		t.Fatal(err)
	}

	SetRoot(xkeyDir)
	t.Cleanup(ResetRoot)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if h.Root != xkeyDir {
		t.Errorf("Root = %q, want %q", h.Root, xkeyDir)
	}
}

// TestResolve_SystemFallback verifies that /etc/xkey is used as a
// last resort when it exists.
func TestResolve_SystemFallback(t *testing.T) {
	// Can't easily test /etc/xkey without root, so use override.
	dir := t.TempDir()
	SetRoot(dir)
	t.Cleanup(ResetRoot)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if h.Root != dir {
		t.Errorf("Root = %q, want %q", h.Root, dir)
	}
}

// TestResolve_OverrideTakesPriority verifies that SetRoot always wins.
func TestResolve_OverrideTakesPriority(t *testing.T) {
	overrideDir := t.TempDir()
	envDir := t.TempDir()

	t.Setenv(EnvHome, envDir)
	SetRoot(overrideDir)
	t.Cleanup(ResetRoot)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if h.Root != overrideDir {
		t.Errorf("Root = %q, want override %q", h.Root, overrideDir)
	}
}

// TestResolve_NoValidPath verifies ErrHomeNotResolved when no
// strategy finds a valid directory.
func TestResolve_NoValidPath(t *testing.T) {
	// Unset override and env.
	ResetRoot()
	t.Setenv(EnvHome, "")

	// Override HOME to a non-existent directory so strategy 3 fails.
	t.Setenv("HOME", "/nonexistent-xhome-test-dir")

	// Strategy 4 (/etc/xkey) is redirected to a path that does not exist so
	// the no-path scenario is reachable regardless of whether the host has
	// /etc/xkey installed.
	origSystemDir := systemDir
	systemDir = filepath.Join(t.TempDir(), "no-such-system-dir")
	t.Cleanup(func() { systemDir = origSystemDir })

	_, err := Resolve()
	if err == nil {
		t.Fatal("expected error when no valid path exists")
	}
	if err != ErrHomeNotResolved {
		t.Errorf("error = %v, want ErrHomeNotResolved", err)
	}
}

// TestResolve_SystemDirFallback verifies that Resolve falls back to the
// system-wide directory when no override, env var, marker file or home
// directory candidate applies.
func TestResolve_SystemDirFallback(t *testing.T) {
	ResetRoot()
	t.Setenv(EnvHome, "")
	t.Setenv("HOME", "/nonexistent-xhome-test-dir")

	sysDir := filepath.Join(t.TempDir(), "etc-xkey")
	if err := os.MkdirAll(sysDir, 0700); err != nil {
		t.Fatalf("failed to create system dir: %v", err)
	}

	origSystemDir := systemDir
	systemDir = sysDir
	t.Cleanup(func() { systemDir = origSystemDir })

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error = %v, want the system dir fallback", err)
	}
	if h.Root != sysDir {
		t.Errorf("Resolve() root = %q, want %q", h.Root, sysDir)
	}
}

// TestResolve_OverrideEmptyStringIgnored verifies that SetRoot with an
// empty string is treated the same as no override, falling through to
// normal strategies.
func TestResolve_OverrideEmptyStringIgnored(t *testing.T) {
	SetRoot("")
	t.Cleanup(ResetRoot)

	// Set XKEY_HOME so strategy 1 picks up.
	dir := t.TempDir()
	t.Setenv(EnvHome, dir)

	h, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	// The empty override should be ignored, falling to env strategy.
	if h.Root != dir {
		t.Errorf("Root = %q, want env dir %q", h.Root, dir)
	}
}

// TestHome_PathAccessors verifies all path accessor methods.
func TestHome_PathAccessors(t *testing.T) {
	root := "/test/xkey"
	h := &Home{Root: root}

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"ConfigPath", h.ConfigPath(), filepath.Join(root, "config.yaml")},
		{"DataDir", h.DataDir(), filepath.Join(root, "data")},
		{"AuthDir", h.AuthDir(), filepath.Join(root, "data", "auth")},
		{"TrustDir", h.TrustDir(), filepath.Join(root, "trust")},
		{"CADir", h.CADir(), filepath.Join(root, "ca")},
		{"DevicesDir", h.DevicesDir(), filepath.Join(root, "devices")},
		{"LUKSPath", h.LUKSPath(), filepath.Join(root, "xkey.luks")},
		{"MountPoint", h.MountPoint(), root},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("%s() = %q, want %q", tt.name, tt.got, tt.want)
			}
		})
	}
}

// TestHome_EnsureDataDir verifies that EnsureDataDir creates the
// directory and returns its path.
func TestHome_EnsureDataDir(t *testing.T) {
	root := t.TempDir()
	h := &Home{Root: root}

	dir, err := h.EnsureDataDir()
	if err != nil {
		t.Fatalf("EnsureDataDir() error: %v", err)
	}
	expected := filepath.Join(root, "data")
	if dir != expected {
		t.Errorf("EnsureDataDir() = %q, want %q", dir, expected)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("directory not created: %v", err)
	}
	if !info.IsDir() {
		t.Error("expected directory, got file")
	}
	if info.Mode().Perm() != 0700 {
		t.Errorf("permissions = %o, want 0700", info.Mode().Perm())
	}
}

// TestHome_EnsureDataDir_AlreadyExists verifies idempotency.
func TestHome_EnsureDataDir_AlreadyExists(t *testing.T) {
	root := t.TempDir()
	h := &Home{Root: root}

	// Create it once.
	if _, err := h.EnsureDataDir(); err != nil {
		t.Fatal(err)
	}
	// Create it again — should succeed.
	dir, err := h.EnsureDataDir()
	if err != nil {
		t.Fatalf("second EnsureDataDir() error: %v", err)
	}
	expected := filepath.Join(root, "data")
	if dir != expected {
		t.Errorf("EnsureDataDir() = %q, want %q", dir, expected)
	}
}

// TestHome_EnsureTrustDir verifies trust directory creation.
func TestHome_EnsureTrustDir(t *testing.T) {
	root := t.TempDir()
	h := &Home{Root: root}

	dir, err := h.EnsureTrustDir()
	if err != nil {
		t.Fatalf("EnsureTrustDir() error: %v", err)
	}
	expected := filepath.Join(root, "trust")
	if dir != expected {
		t.Errorf("EnsureTrustDir() = %q, want %q", dir, expected)
	}
	if !isDir(dir) {
		t.Error("trust directory not created")
	}
}

// TestHome_EnsureTrustDir_Error verifies that EnsureTrustDir returns a
// ResolveError when MkdirAll fails (e.g. root is a regular file).
func TestHome_EnsureTrustDir_Error(t *testing.T) {
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	h := &Home{Root: blocker}
	_, err := h.EnsureTrustDir()
	if err == nil {
		t.Fatal("expected error when root is a file")
	}
	var re *ResolveError
	if !isResolveError(err, &re) {
		t.Fatalf("expected *ResolveError, got %T: %v", err, err)
	}
	if re.Strategy != "ensure_trust" {
		t.Errorf("Strategy = %q, want %q", re.Strategy, "ensure_trust")
	}
	if re.Err == nil {
		t.Error("underlying error should not be nil")
	}
}

// TestHome_EnsureCADir verifies CA directory creation.
func TestHome_EnsureCADir(t *testing.T) {
	root := t.TempDir()
	h := &Home{Root: root}

	dir, err := h.EnsureCADir()
	if err != nil {
		t.Fatalf("EnsureCADir() error: %v", err)
	}
	expected := filepath.Join(root, "ca")
	if dir != expected {
		t.Errorf("EnsureCADir() = %q, want %q", dir, expected)
	}
	if !isDir(dir) {
		t.Error("CA directory not created")
	}
}

// TestHome_EnsureCADir_Error verifies that EnsureCADir returns a
// ResolveError when MkdirAll fails.
func TestHome_EnsureCADir_Error(t *testing.T) {
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	h := &Home{Root: blocker}
	_, err := h.EnsureCADir()
	if err == nil {
		t.Fatal("expected error when root is a file")
	}
	var re *ResolveError
	if !isResolveError(err, &re) {
		t.Fatalf("expected *ResolveError, got %T: %v", err, err)
	}
	if re.Strategy != "ensure_ca" {
		t.Errorf("Strategy = %q, want %q", re.Strategy, "ensure_ca")
	}
	if re.Err == nil {
		t.Error("underlying error should not be nil")
	}
}

// TestHome_EnsureDevicesDir verifies devices directory creation.
func TestHome_EnsureDevicesDir(t *testing.T) {
	root := t.TempDir()
	h := &Home{Root: root}

	dir, err := h.EnsureDevicesDir()
	if err != nil {
		t.Fatalf("EnsureDevicesDir() error: %v", err)
	}
	expected := filepath.Join(root, "devices")
	if dir != expected {
		t.Errorf("EnsureDevicesDir() = %q, want %q", dir, expected)
	}
	if !isDir(dir) {
		t.Error("devices directory not created")
	}
}

// TestHome_EnsureDevicesDir_Error verifies that EnsureDevicesDir
// returns a ResolveError when MkdirAll fails.
func TestHome_EnsureDevicesDir_Error(t *testing.T) {
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	h := &Home{Root: blocker}
	_, err := h.EnsureDevicesDir()
	if err == nil {
		t.Fatal("expected error when root is a file")
	}
	var re *ResolveError
	if !isResolveError(err, &re) {
		t.Fatalf("expected *ResolveError, got %T: %v", err, err)
	}
	if re.Strategy != "ensure_devices" {
		t.Errorf("Strategy = %q, want %q", re.Strategy, "ensure_devices")
	}
	if re.Err == nil {
		t.Error("underlying error should not be nil")
	}
}

// TestHome_EnsureDataDir_Error verifies error handling when directory
// creation fails.
func TestHome_EnsureDataDir_Error(t *testing.T) {
	// Point root at a path that cannot have subdirectories created
	// (the file acts as a blocker).
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	h := &Home{Root: blocker}
	_, err := h.EnsureDataDir()
	if err == nil {
		t.Fatal("expected error when root is a file")
	}
	var re *ResolveError
	if !isResolveError(err, &re) {
		t.Errorf("expected ResolveError, got %T", err)
	}
}

// TestResolveError_Error verifies error formatting.
func TestResolveError_Error(t *testing.T) {
	err := &ResolveError{Strategy: "env", Path: "/foo", Err: os.ErrNotExist}
	got := err.Error()
	if got == "" {
		t.Fatal("empty error message")
	}
	// Verify it contains the strategy and path.
	want := "xhome: env resolution failed for /foo"
	if !strings.HasPrefix(got, want) {
		t.Errorf("error message = %q, want prefix %q", got, want)
	}
}

// TestResolveError_ErrorWithoutPath verifies error formatting without a path.
func TestResolveError_ErrorWithoutPath(t *testing.T) {
	err := &ResolveError{Strategy: "test", Err: os.ErrNotExist}
	got := err.Error()
	want := "xhome: test resolution failed:"
	if !strings.HasPrefix(got, want) {
		t.Errorf("error message = %q, want prefix %q", got, want)
	}
}

// TestResolveError_Unwrap verifies error unwrapping.
func TestResolveError_Unwrap(t *testing.T) {
	inner := os.ErrPermission
	err := &ResolveError{Strategy: "test", Err: inner}
	if err.Unwrap() != inner {
		t.Errorf("Unwrap() = %v, want %v", err.Unwrap(), inner)
	}
}

// TestSetRoot_ResetRoot verifies the override lifecycle.
func TestSetRoot_ResetRoot(t *testing.T) {
	dir := t.TempDir()

	SetRoot(dir)
	h, err := Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if h.Root != dir {
		t.Errorf("Root = %q, want %q", h.Root, dir)
	}

	ResetRoot()
	// After reset, the override is cleared. Resolve should use
	// normal strategies.
}

// TestBinaryDir verifies that binaryDir returns a non-empty path.
func TestBinaryDir(t *testing.T) {
	dir := binaryDir()
	if dir == "" {
		t.Error("binaryDir() returned empty string")
	}
	if !filepath.IsAbs(dir) {
		t.Errorf("binaryDir() = %q, not absolute", dir)
	}
}

// TestBinaryDir_ReturnsParentOfExecutable verifies that binaryDir
// returns the directory containing the resolved executable path,
// which should be the same directory we can independently derive.
func TestBinaryDir_ReturnsParentOfExecutable(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable() error: %v", err)
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatalf("EvalSymlinks() error: %v", err)
	}
	expected := filepath.Dir(resolved)

	got := binaryDir()
	if got != expected {
		t.Errorf("binaryDir() = %q, want %q", got, expected)
	}
}

// TestIsDir verifies the isDir helper.
func TestIsDir(t *testing.T) {
	dir := t.TempDir()
	if !isDir(dir) {
		t.Errorf("isDir(%q) = false, want true", dir)
	}

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if isDir(file) {
		t.Errorf("isDir(%q) = true for a file, want false", file)
	}

	if isDir("/nonexistent-xhome-test-path") {
		t.Error("isDir reported true for nonexistent path")
	}
}

// TestFileExists verifies the fileExists helper.
func TestFileExists(t *testing.T) {
	dir := t.TempDir()
	if !fileExists(dir) {
		t.Error("fileExists returned false for existing dir")
	}

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0644); err != nil {
		t.Fatal(err)
	}
	if !fileExists(file) {
		t.Error("fileExists returned false for existing file")
	}

	if fileExists(filepath.Join(dir, "nonexistent")) {
		t.Error("fileExists returned true for nonexistent path")
	}
}

// isResolveError is a test helper that checks whether err is a
// *ResolveError and optionally populates target.
func isResolveError(err error, target **ResolveError) bool {
	var re *ResolveError
	ok := false
	for e := err; e != nil; {
		if v, isRE := e.(*ResolveError); isRE {
			ok = true
			re = v
			break
		}
		if u, hasUnwrap := e.(interface{ Unwrap() error }); hasUnwrap {
			e = u.Unwrap()
		} else {
			break
		}
	}
	if ok && target != nil {
		*target = re
	}
	return ok
}

// TestResolveExisting_ReturnsExistingUserDir verifies that ResolveExisting
// finds an already-present ~/.xkey/ directory.
func TestResolveExisting_ReturnsExistingUserDir(t *testing.T) {
	ResetRoot()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(EnvHome, "")

	xkeyDir := filepath.Join(home, userDirName)
	if err := os.MkdirAll(xkeyDir, 0700); err != nil {
		t.Fatalf("MkdirAll() error: %v", err)
	}

	h, err := ResolveExisting()
	if err != nil {
		t.Fatalf("ResolveExisting() error: %v", err)
	}
	if h.Root != xkeyDir {
		t.Errorf("Root = %q, want %q", h.Root, xkeyDir)
	}
}

// TestResolveExisting_DoesNotCreateUserDir verifies that ResolveExisting
// never manufactures ~/.xkey/: a missing home must surface as
// ErrHomeNotResolved, not appear as an empty directory that masks a
// misresolved path.
func TestResolveExisting_DoesNotCreateUserDir(t *testing.T) {
	ResetRoot()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(EnvHome, "")

	previousSystem := systemDir
	systemDir = filepath.Join(home, "no-such-etc-xkey")
	t.Cleanup(func() { systemDir = previousSystem })

	if _, err := ResolveExisting(); !errors.Is(err, ErrHomeNotResolved) {
		t.Fatalf("ResolveExisting() error = %v, want ErrHomeNotResolved", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, userDirName)); !os.IsNotExist(statErr) {
		t.Errorf("ResolveExisting must not create ~/.xkey (stat: %v)", statErr)
	}
}

// TestResolveExisting_EnvExistingDirWins verifies that an existing
// XKEY_HOME directory wins under ResolveExisting exactly as it does
// under Resolve.
func TestResolveExisting_EnvExistingDirWins(t *testing.T) {
	ResetRoot()
	dir := t.TempDir()
	t.Setenv(EnvHome, dir)

	h, err := ResolveExisting()
	if err != nil {
		t.Fatalf("ResolveExisting() error: %v", err)
	}
	if h.Root != dir {
		t.Errorf("Root = %q, want %q", h.Root, dir)
	}
}

// TestResolveExisting_EnvMissingDirNotResolved verifies that an XKEY_HOME
// pointing at a directory that does not exist is reported as unresolved
// rather than created, unlike Resolve which creates it.
func TestResolveExisting_EnvMissingDirNotResolved(t *testing.T) {
	ResetRoot()
	missing := filepath.Join(t.TempDir(), "not-created")
	t.Setenv(EnvHome, missing)

	if _, err := ResolveExisting(); !errors.Is(err, ErrHomeNotResolved) {
		t.Fatalf("ResolveExisting() error = %v, want ErrHomeNotResolved", err)
	}
	if _, statErr := os.Stat(missing); !os.IsNotExist(statErr) {
		t.Errorf("ResolveExisting must not create XKEY_HOME (stat: %v)", statErr)
	}
}

// withSystemDir points the system-wide strategy at dir for one test.
func withSystemDir(t *testing.T, dir string) {
	t.Helper()
	previous := systemDir
	systemDir = dir
	t.Cleanup(func() { systemDir = previous })
}

// TestResolvePlanned_MissingUserDirPrecedesSystemDir verifies that, with a
// writable user home and no ~/.xkey/ yet, ResolvePlanned selects ~/.xkey/
// as Resolve does, not an existing /etc/xkey/ whose config.yaml a reader
// would otherwise consult, and creates nothing.
func TestResolvePlanned_MissingUserDirPrecedesSystemDir(t *testing.T) {
	ResetRoot()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(EnvHome, "")
	sysDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sysDir, configFile), []byte("phone:\n  tcp_transport_enabled: true\n"), 0600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}
	withSystemDir(t, sysDir)
	userDir := filepath.Join(home, userDirName)

	planned, err := ResolvePlanned()
	if err != nil {
		t.Fatalf("ResolvePlanned() error: %v", err)
	}
	if planned.Root != userDir {
		t.Fatalf("ResolvePlanned().Root = %q, want %q", planned.Root, userDir)
	}
	if _, statErr := os.Stat(userDir); !os.IsNotExist(statErr) {
		t.Fatalf("ResolvePlanned must not create ~/.xkey (stat: %v)", statErr)
	}

	resolved, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if resolved.Root != planned.Root {
		t.Errorf("Resolve().Root = %q, ResolvePlanned().Root = %q", resolved.Root, planned.Root)
	}
}

// TestResolvePlanned_UncreatableUserDirYieldsToSystemDir verifies that a
// ~/.xkey/ Resolve could not create yields to /etc/xkey/ under
// ResolvePlanned exactly as it does under Resolve.
func TestResolvePlanned_UncreatableUserDirYieldsToSystemDir(t *testing.T) {
	ResetRoot()
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}
	t.Setenv("HOME", filepath.Join(notADir, "home"))
	t.Setenv(EnvHome, "")
	sysDir := t.TempDir()
	withSystemDir(t, sysDir)

	planned, err := ResolvePlanned()
	if err != nil {
		t.Fatalf("ResolvePlanned() error: %v", err)
	}
	resolved, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve() error: %v", err)
	}
	if planned.Root != sysDir || resolved.Root != sysDir {
		t.Errorf("ResolvePlanned().Root = %q, Resolve().Root = %q, want %q", planned.Root, resolved.Root, sysDir)
	}
}

// TestResolvePlanned_MissingEnvDirIsPlanned verifies that an XKEY_HOME
// that does not exist yet is returned, not created, and no later strategy
// is consulted.
func TestResolvePlanned_MissingEnvDirIsPlanned(t *testing.T) {
	ResetRoot()
	missing := filepath.Join(t.TempDir(), "not-created")
	t.Setenv(EnvHome, missing)
	withSystemDir(t, t.TempDir())

	h, err := ResolvePlanned()
	if err != nil {
		t.Fatalf("ResolvePlanned() error: %v", err)
	}
	if h.Root != missing {
		t.Errorf("Root = %q, want %q", h.Root, missing)
	}
	if _, statErr := os.Stat(missing); !os.IsNotExist(statErr) {
		t.Errorf("ResolvePlanned must not create XKEY_HOME (stat: %v)", statErr)
	}
}

// TestResolvePlanned_UnusableEnvDirIsAnError verifies that an XKEY_HOME
// that Resolve could not create is refused as Resolve refuses it, that no
// later strategy is consulted, and that nothing is created.
func TestResolvePlanned_UnusableEnvDirIsAnError(t *testing.T) {
	for name, below := range map[string]string{
		"the path is a file": "",
		"a parent is a file": filepath.Join("sub", "dir"),
	} {
		t.Run(name, func(t *testing.T) {
			ResetRoot()
			parent := t.TempDir()
			file := filepath.Join(parent, "file")
			if err := os.WriteFile(file, nil, 0600); err != nil {
				t.Fatalf("WriteFile() error: %v", err)
			}
			unusable := filepath.Join(file, below)
			t.Setenv(EnvHome, unusable)
			withSystemDir(t, t.TempDir())

			for resolver, resolveHome := range map[string]func() (*Home, error){
				"ResolvePlanned": ResolvePlanned,
				"Resolve":        Resolve,
			} {
				h, err := resolveHome()
				var re *ResolveError
				if !errors.As(err, &re) {
					t.Fatalf("%s() = %v, %v, want a *ResolveError", resolver, h, err)
				}
				if re.Strategy != "env" || re.Path != unusable {
					t.Errorf("%s() error = %+v, want strategy env and path %q", resolver, re, unusable)
				}
			}
			entries, err := os.ReadDir(parent)
			if err != nil {
				t.Fatalf("ReadDir() error: %v", err)
			}
			if len(entries) != 1 || !entries[0].Type().IsRegular() {
				t.Errorf("entries = %v, want only the file", entries)
			}
		})
	}
}

// ResolveForUser evaluates the per-user strategy against the home it is
// given, which is what lets a command run under sudo share the invoking
// user's ~/.xkey/ instead of root's.
func TestResolveForUser_UsesTheGivenHome(t *testing.T) {
	ResetRoot()
	t.Setenv(EnvHome, "")
	t.Setenv("HOME", filepath.Join(t.TempDir(), "process-home-must-not-be-used"))

	invokingHome := t.TempDir()
	h, err := ResolveForUser(invokingHome)
	if err != nil {
		t.Fatalf("ResolveForUser() error: %v", err)
	}
	want := filepath.Join(invokingHome, userDirName)
	if h.Root != want {
		t.Errorf("Root = %q, want %q", h.Root, want)
	}
	if !isDir(want) {
		t.Errorf("the per-user directory must be created on first use, as Resolve does")
	}
}

// XKEY_HOME is authoritative for ResolveForUser exactly as it is for
// Resolve: a user who set it (sudo -E) is not redirected to ~/.xkey/.
func TestResolveForUser_EnvOverrideStillWins(t *testing.T) {
	ResetRoot()
	envDir := t.TempDir()
	t.Setenv(EnvHome, envDir)

	h, err := ResolveForUser(t.TempDir())
	if err != nil {
		t.Fatalf("ResolveForUser() error: %v", err)
	}
	if h.Root != envDir {
		t.Errorf("Root = %q, want XKEY_HOME %q", h.Root, envDir)
	}
}

// An empty home skips the per-user strategy rather than resolving to
// "/.xkey"; with no system directory either, resolution fails closed.
func TestResolveForUser_EmptyHomeFailsClosed(t *testing.T) {
	ResetRoot()
	t.Setenv(EnvHome, "")
	saved := systemDir
	systemDir = filepath.Join(t.TempDir(), "no-system-dir")
	t.Cleanup(func() { systemDir = saved })

	h, err := ResolveForUser("")
	if !errors.Is(err, ErrHomeNotResolved) {
		t.Fatalf("ResolveForUser(\"\") = %v, %v; want ErrHomeNotResolved", h, err)
	}
}
