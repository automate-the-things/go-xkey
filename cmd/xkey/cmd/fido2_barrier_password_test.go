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

package cmd

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/xhome"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeBarrierPasswordFile returns the path of a password file with content.
func writeBarrierPasswordFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "barrier.pw")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// The TPM counts every failed authorization, so an empty password never
// reaches a tpm2 barrier that has one.
func TestResolveSecretStoreBackend_TPM2BarrierRefusesAnEmptyPassword(t *testing.T) {
	dir, home := isolateBarrier(t), t.TempDir()
	t.Setenv(xhome.EnvHome, home)
	tpm := withTPM2Barrier(t, home, dir, testSSHBarrierPassword)

	for name, content := range map[string]string{
		"empty file":       "",
		"empty first line": "\n" + testSSHBarrierPassword + "\n",
		"blank first line": " \t\n",
	} {
		t.Run(name, func(t *testing.T) {
			tpm.unseals = nil
			cmd, _ := sshTestCmd(t)
			require.NoError(t, cmd.Flags().Set("barrier-password-file", writeBarrierPasswordFile(t, content)))
			backend, opened, err := resolveSecretStoreBackend(cmd, dir, "test", slog.Default())
			requireNoBarrierPassword(t, err)
			assert.False(t, opened)
			assert.Nil(t, backend)
			assert.Empty(t, tpm.unseals)
		})
	}
}
