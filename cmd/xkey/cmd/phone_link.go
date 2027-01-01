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

//go:build ble && !softphone

package cmd

import (
	"github.com/automate-the-things/go-xkey/pkg/phone"
)

// openPhoneTransport opens the link to a phone that pairing scans for and a
// device session reconnects to. In this build, which is every release build,
// the link is Bluetooth and only Bluetooth: nothing here reads a flag, a
// configuration key or an environment variable that could select another one.
// The software-phone build replaces this file (phone_link_softphone.go).
func openPhoneTransport(cfg *phone.BLETransportConfig) (pairingTransport, error) {
	transport, err := phone.NewBLETransport(cfg)
	if err != nil {
		return nil, err
	}
	return transport, nil
}

// openPhoneKeyBackend builds the phone key backend over Bluetooth. Ownership
// of cfg.LocalStaticKey follows phone.NewPhoneKeyBackend's rules unchanged.
func openPhoneKeyBackend(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
	return phone.NewPhoneKeyBackend(cfg)
}
