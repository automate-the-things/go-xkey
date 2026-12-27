//go:build unix

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package stdio

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestForFile_NameBelongsToAPipe: a pipe that nobody writes to has taken the name of
// the log. The write goes to the log and does not wait for the pipe.
func TestForFile_NameBelongsToAPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xkey.log")
	lines := ForFile(openLog(t, path))
	require.NoError(t, os.Rename(path, path+".1"))
	require.NoError(t, unix.Mkfifo(path, 0600))
	written := make(chan error, 1)
	go func() {
		_, err := lines.Write([]byte("line\n"))
		written <- err
	}()
	select {
	case err := <-written:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("the write waits for the pipe")
	}
	got, err := os.ReadFile(path + ".1")
	require.NoError(t, err)
	require.Equal(t, "line\n", string(got))
}
