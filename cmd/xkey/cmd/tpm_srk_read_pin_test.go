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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReadOptionalPIN_NoTerminal proves a PIN prompt with no terminal on
// stdin (a pipe, CI, a service) fails as a read_so_pin PINCommandError after
// printing the prompt, instead of returning an empty PIN that a caller would
// treat as "no PIN set".
func TestReadOptionalPIN_NoTerminal(t *testing.T) {
	withEmptyStdin(t)

	var out bytes.Buffer
	pin, err := readOptionalPIN(&out, "SO PIN (optional): ")
	require.Error(t, err)
	assert.Empty(t, pin)

	var pinErr *PINCommandError
	require.True(t, errors.As(err, &pinErr), "got %T", err)
	assert.Equal(t, "read_so_pin", pinErr.Operation)
	assert.Equal(t, "SO PIN (optional): \n", out.String())
}

// withEmptyStdin points os.Stdin at an empty regular file for the test, so
// code that reads a password from stdin fails at once instead of waiting on a
// terminal.
func withEmptyStdin(t *testing.T) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	require.NoError(t, err)
	previous := os.Stdin
	os.Stdin = f
	t.Cleanup(func() {
		os.Stdin = previous
		_ = f.Close()
	})
}
