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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingPEMWriter struct{}

func (failingPEMWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// The PEM encoder's write error reaches the caller.
func TestWriteCertificatesPEM_ReturnsTheWriterError(t *testing.T) {
	err := writeCertificatesPEM(failingPEMWriter{}, []byte{0x30, 0x00})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "disk full")
}

// Without a path the certificates go to the writer.
func TestWritePEMOutput_NoPathWritesToTheWriter(t *testing.T) {
	var out bytes.Buffer

	require.NoError(t, writePEMOutput(&out, "", []byte{0x30, 0x00}))

	assert.Contains(t, out.String(), "-----BEGIN CERTIFICATE-----")
}

// A path in a directory that does not exist fails before anything is
// written, naming the path.
func TestWritePEMOutput_MissingDirectoryIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "cert.pem")

	err := writePEMOutput(&bytes.Buffer{}, path, []byte{0x30, 0x00})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "acme: write "+path)
	assert.NoFileExists(t, path)
}

// When the final rename fails (the path is a directory that is not empty)
// the error names the path and no temporary file is left beside it.
func TestWritePEMOutput_FailedRenameLeavesNoTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")
	require.NoError(t, os.MkdirAll(filepath.Join(path, "occupied"), 0o750))

	err := writePEMOutput(&bytes.Buffer{}, path, []byte{0x30, 0x00})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "acme: write "+path)
	entries, readErr := os.ReadDir(dir)
	require.NoError(t, readErr)
	require.Len(t, entries, 1)
	assert.Equal(t, "cert.pem", entries[0].Name())
}

// A successful write leaves a world-readable PEM file at the path.
func TestWritePEMOutput_WritesAReadablePEMFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert.pem")

	require.NoError(t, writePEMOutput(&bytes.Buffer{}, path, []byte{0x30, 0x00}))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	body, err := root.ReadFile("cert.pem")
	require.NoError(t, err)
	assert.Contains(t, string(body), "-----BEGIN CERTIFICATE-----")
}
