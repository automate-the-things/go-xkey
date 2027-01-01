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

// Package xhome provides unified path resolution for xKey.
//
// Every xKey component (CLI, GUI, LUKS, config) resolves paths through
// a single [Home] value. The resolution order is:
//
//  1. XKEY_HOME environment variable (explicit override)
//  2. Binary's own directory, if it contains a .xkey-home marker file
//  3. ~/.xkey/ (per-user default)
//  4. /etc/xkey/ (system-wide fallback, typically read-only)
//
// The first candidate that exists as a directory (or can be created in
// the case of ~/.xkey/) wins.
package xhome

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
)

const (
	// EnvHome is the environment variable that overrides all other
	// resolution strategies.
	EnvHome = "XKEY_HOME"

	// MarkerFile is the name of the file whose presence in the
	// binary's directory signals that directory is the xKey home.
	MarkerFile = ".xkey-home"

	// userDirName is the default directory name under $HOME.
	userDirName = ".xkey"

	// configFile is the configuration file name.
	configFile = "config.yaml"

	// luksFile is the LUKS container file name.
	luksFile = "xkey.luks"

	// dataDirName is the barrier-encrypted data directory.
	dataDirName = "data"

	// trustDirName is the trust store directory (public CA certs).
	trustDirName = "trust"

	// caDirName is the local User CA directory.
	caDirName = "ca"

	// devicesDirName is the paired device configs directory.
	devicesDirName = "devices"

	// AuthDirName is the server-login directory under the data directory:
	// the registered servers and the login tokens `xkey auth login` stores.
	AuthDirName = "auth"
)

// override allows tests to inject a specific root directory without
// touching the filesystem or environment. When non-nil the pointed-to
// string is returned by Resolve without probing any strategy.
var override atomic.Pointer[string]

// SetRoot overrides the resolved root for testing. Pair with ResetRoot.
func SetRoot(dir string) {
	override.Store(&dir)
}

// ResetRoot clears any override set by SetRoot.
func ResetRoot() {
	override.Store(nil)
}

// Home holds the resolved xKey root directory and provides accessors
// for every well-known path beneath it.
type Home struct {
	// Root is the resolved root directory.
	Root string
}

// Resolve probes the four resolution strategies in order and returns a
// Home pointing at the first valid candidate.
//
// For the user-home strategy (~/.xkey/), the directory is created with
// 0700 permissions if it does not already exist.
// systemDir is the system-wide fallback directory. It is a variable rather
// than a constant so tests can point the last resolution strategy at a path
// that is known not to exist, instead of depending on whether /etc/xkey
// happens to be present on the machine running the tests.
var systemDir = "/etc/xkey"

func Resolve() (*Home, error) {
	return resolve(resolveCreate, os.UserHomeDir)
}

// ResolveForUser probes the same strategies as Resolve, in the same order,
// but the per-user strategy (~/.xkey/) is evaluated against homeDir instead
// of the current process's home directory. A command that runs under sudo
// uses it to share state with the invoking user's own session rather than
// with root's: the invoking user's home is passed in, and XKEY_HOME and
// portable mode still take precedence exactly as they do for Resolve. An
// empty homeDir skips the per-user strategy.
func ResolveForUser(homeDir string) (*Home, error) {
	return resolve(resolveCreate, func() (string, error) {
		if homeDir == "" {
			return "", ErrHomeNotResolved
		}
		return homeDir, nil
	})
}

// ResolveExisting probes the same strategies as Resolve, in the same
// order, but never creates a directory: a candidate wins only if it
// already exists. Read-only commands use it so that inspecting state
// cannot manufacture an empty xKey home that masks a misresolved path.
func ResolveExisting() (*Home, error) {
	return resolve(resolveExisting, os.UserHomeDir)
}

// ResolvePlanned returns the home Resolve would return, probing the same
// strategies in the same order, but creates nothing: a missing XKEY_HOME,
// or a missing ~/.xkey/ that Resolve could create, is returned as it would
// be once created. An XKEY_HOME that Resolve could not create, for example
// because a parent is a file, is an error. A command that only inspects the active home's
// configuration uses it so that it reads the same home as a command that
// resolves with Resolve, without leaving state behind. Unlike
// ResolveExisting, a missing ~/.xkey/ does not yield to /etc/xkey/.
func ResolvePlanned() (*Home, error) {
	return resolve(resolvePlanned, os.UserHomeDir)
}

// resolveMode selects how resolve treats a candidate that does not exist yet.
type resolveMode int

const (
	// resolveCreate creates a missing XKEY_HOME or ~/.xkey/ on first use.
	resolveCreate resolveMode = iota
	// resolveExisting lets only directories that already exist win.
	resolveExisting
	// resolvePlanned returns the directory resolveCreate would create,
	// without creating it.
	resolvePlanned
)

// resolve implements Resolve, ResolveForUser, ResolveExisting and
// ResolvePlanned; mode selects how a missing candidate is treated.
// userHome supplies the home directory the per-user strategy is evaluated
// against; an error from it skips that strategy.
func resolve(mode resolveMode, userHome func() (string, error)) (*Home, error) {
	// Check test override first.
	if ptr := override.Load(); ptr != nil && *ptr != "" {
		return &Home{Root: *ptr}, nil
	}

	// Strategy 1: XKEY_HOME environment variable.
	if env := os.Getenv(EnvHome); env != "" {
		abs, err := SystemPath(env)
		if err != nil {
			return nil, &ResolveError{Strategy: "env", Path: env, Err: fmt.Errorf("%w: %w", ErrHomeNotResolved, err)}
		}
		if isDir(abs) {
			return &Home{Root: abs}, nil
		}
		switch mode {
		case resolveExisting:
			return nil, ErrHomeNotResolved
		case resolvePlanned:
			// Resolve would create it, or fail: either way no other
			// strategy is consulted.
			if !canCreateDir(abs) {
				return nil, &ResolveError{Strategy: "env", Path: abs, Err: ErrHomeNotResolved}
			}
			return &Home{Root: abs}, nil
		}
		// If the env var is set, treat it as authoritative even if the
		// directory doesn't exist yet — create it.
		if err := os.MkdirAll(abs, 0700); err != nil {
			return nil, &ResolveError{Strategy: "env", Path: abs, Err: err}
		}
		return &Home{Root: abs}, nil
	}

	// Strategy 2: Binary's own directory (portable/USB mode).
	if binDir := binaryDir(); binDir != "" {
		marker := filepath.Join(binDir, MarkerFile)
		if fileExists(marker) && isDir(binDir) {
			return &Home{Root: binDir}, nil
		}
	}

	// Strategy 3: ~/.xkey/ (per-user default).
	if home, err := userHome(); err == nil {
		userDir := filepath.Join(home, userDirName)
		if isDir(userDir) {
			return &Home{Root: userDir}, nil
		}
		switch mode {
		case resolveCreate:
			// Create the directory on first use.
			if err := os.MkdirAll(userDir, 0700); err == nil {
				return &Home{Root: userDir}, nil
			}
		case resolvePlanned:
			if canCreateDir(userDir) {
				return &Home{Root: userDir}, nil
			}
		}
	}

	// Strategy 4: /etc/xkey/ (system-wide, read-only).
	if isDir(systemDir) {
		return &Home{Root: systemDir}, nil
	}

	return nil, ErrHomeNotResolved
}

// SystemPath returns the absolute path of the directory that the system finds
// at path, a value of XKEY_HOME. Everything that derives a path from that
// variable must use it, so that all of them mean the same directory.
//
// filepath.Abs removes "link/.." as text, but the system follows the link
// first, so a path with a ".." is resolved name by name. Each name before the
// last ".." must exist, as it must for the system. The names after it that do
// not exist yet stay as they are. A path without a ".." is only made absolute.
func SystemPath(path string) (string, error) {
	const separator = string(filepath.Separator)
	if !slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "..") {
		return filepath.Abs(path)
	}
	if !filepath.IsAbs(path) {
		workDir, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = workDir + separator + path
	}
	volume := filepath.VolumeName(path)
	current := volume + separator
	names := strings.Split(filepath.ToSlash(path[len(volume):]), "/")
	mayMiss := len(names) // the index after the last ".."
	for mayMiss > 0 && names[mayMiss-1] != ".." {
		mayMiss--
	}
	for i, name := range names {
		next := current + separator + name
		resolved, err := filepath.EvalSymlinks(next)
		if err != nil {
			// Only a name that is not there can be created, and only when no
			// ".." follows it. A link without a target is there.
			if _, statErr := os.Lstat(next); i < mayMiss || !errors.Is(statErr, fs.ErrNotExist) {
				return "", err
			}
			resolved = filepath.Clean(next)
		}
		current = resolved
	}
	return current, nil
}

// ConfigPath returns the path to the configuration file.
func (h *Home) ConfigPath() string {
	return filepath.Join(h.Root, configFile)
}

// DataDir returns the path to the barrier-encrypted data directory.
func (h *Home) DataDir() string {
	return filepath.Join(h.Root, dataDirName)
}

// AuthDir returns the path to the server-login directory (registered
// servers and stored login tokens) under the data directory.
func (h *Home) AuthDir() string {
	return filepath.Join(h.DataDir(), AuthDirName)
}

// TrustDir returns the path to the trust store directory.
func (h *Home) TrustDir() string {
	return filepath.Join(h.Root, trustDirName)
}

// CADir returns the path to the local User CA directory.
func (h *Home) CADir() string {
	return filepath.Join(h.Root, caDirName)
}

// DevicesDir returns the path to the paired device configs directory.
func (h *Home) DevicesDir() string {
	return filepath.Join(h.Root, devicesDirName)
}

// LUKSPath returns the path to the LUKS container file.
func (h *Home) LUKSPath() string {
	return filepath.Join(h.Root, luksFile)
}

// MountPoint returns the root directory itself, which is where a LUKS
// volume is mounted in encrypted mode.
func (h *Home) MountPoint() string {
	return h.Root
}

// EnsureDataDir creates the data directory with 0700 permissions if it
// does not already exist and returns its path.
func (h *Home) EnsureDataDir() (string, error) {
	dir := h.DataDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", &ResolveError{Strategy: "ensure_data", Path: dir, Err: err}
	}
	return dir, nil
}

// EnsureTrustDir creates the trust directory with 0700 permissions if
// it does not already exist and returns its path.
func (h *Home) EnsureTrustDir() (string, error) {
	dir := h.TrustDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", &ResolveError{Strategy: "ensure_trust", Path: dir, Err: err}
	}
	return dir, nil
}

// EnsureCADir creates the CA directory with 0700 permissions if it
// does not already exist and returns its path.
func (h *Home) EnsureCADir() (string, error) {
	dir := h.CADir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", &ResolveError{Strategy: "ensure_ca", Path: dir, Err: err}
	}
	return dir, nil
}

// EnsureDevicesDir creates the devices directory with 0700 permissions
// if it does not already exist and returns its path.
func (h *Home) EnsureDevicesDir() (string, error) {
	dir := h.DevicesDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", &ResolveError{Strategy: "ensure_devices", Path: dir, Err: err}
	}
	return dir, nil
}

// binaryDir returns the directory containing the running binary, or
// empty string on any error.
func binaryDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return ""
	}
	return filepath.Dir(resolved)
}

// isDir reports whether path exists and is a directory.
func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// fileExists reports whether path exists (file or directory).
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// nearestExistingDir returns the nearest ancestor of path, path included,
// that exists, and whether it is a directory. Only a missing component is
// climbed past: any other lookup error stops the walk with ok false.
func nearestExistingDir(path string) (string, bool) {
	for dir := filepath.Clean(path); ; {
		info, err := os.Stat(dir)
		if err == nil {
			return dir, info.IsDir()
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", false
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}
