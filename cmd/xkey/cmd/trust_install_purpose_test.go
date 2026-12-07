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
	"bytes"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// TestTrustInstallXKMSd_QuarantinedRootRefused: install-system puts only a
// TLS-eligible server root into the OS store; a quarantined root is refused.
func TestTrustInstallXKMSd_QuarantinedRootRefused(t *testing.T) {
	fake := c704cOS(t, nil)
	fingerprint := startTrustXKMSd(t)

	var classifyOut bytes.Buffer
	require.NoError(t, runTrustClassify(newTrustAddTestCommand(t, &classifyOut, "synced", ""), []string{fingerprint}))

	var buf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&buf)
	err := runTrustInstall(cmd, []string{fingerprint})
	require.ErrorIs(t, err, ErrTrustInstallFailed)
	require.Contains(t, err.Error(), "synced")
	require.Empty(t, fake.installed)
	require.Empty(t, buf.String())
}
