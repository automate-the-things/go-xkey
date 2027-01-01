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

package main

import (
	"context"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// errUSBNotBuilt refuses a USB run in a build that has no USB transport. No
// build has one yet.
var errUSBNotBuilt error = &MessageError{Msg: "built without USB support"}

// usbSupport reports whether this build can run over USB: nil when it can.
func usbSupport() error {
	return errUSBNotBuilt
}

// openUSBTransport opens the phone's accessory device. This build cannot.
func openUSBTransport(context.Context, probeArgs) (pairingproto.Transport, error) {
	return nil, errUSBNotBuilt
}
