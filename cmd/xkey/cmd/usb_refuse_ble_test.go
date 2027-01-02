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

//go:build ble

package cmd

import (
	"log/slog"
	"testing"

	"github.com/spf13/cobra"
)

// TestUSBRefusal_PhoneBridgeUsers has the users of dialXKMSd that only the
// ble build has.
func TestUSBRefusal_PhoneBridgeUsers(t *testing.T) {
	fido2Start := func(logger *slog.Logger) error {
		_, err := connectXKMSdBridge(nil, &cobra.Command{}, testListenDevice, nil, logger)
		return err
	}
	t.Run("fido2 start", func(t *testing.T) {
		requireBridgeRefusesUSB(t, fido2Start)
	})
	t.Run("fido2 start, bridge not enabled", func(t *testing.T) {
		requireBridgeOffIgnoresUSB(t, fido2Start)
	})
	t.Run("device share", func(t *testing.T) {
		requireBridgeRefusesUSB(t, func(logger *slog.Logger) error {
			_, err := loadSharedKeyMaterial("software", "my-key", false, logger)
			return err
		})
	})
}
