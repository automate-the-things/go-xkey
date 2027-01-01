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

package pairing

import (
	"encoding/binary"
)

// formatShortAuthString renders the first 6 bytes of binding as three
// four-digit decimal groups, "####-####-####", each group a big-endian uint16
// reduced mod 10000. It is not a substitute for the full 32-byte binding but a
// human-checkable summary of it, the same role a Signal-style safety-number
// block plays. Split out from NoiseChannel.ComparisonCode so the conformance
// vector test can pin the format against a fixed binding value without going
// through a live handshake.
func formatShortAuthString(binding []byte) string {
	group := func(b []byte) uint16 {
		return binary.BigEndian.Uint16(b) % 10000
	}
	return formatSASGroup(group(binding[0:2])) + "-" +
		formatSASGroup(group(binding[2:4])) + "-" +
		formatSASGroup(group(binding[4:6]))
}

// formatSASGroup zero-pads a group to exactly four digits.
func formatSASGroup(n uint16) string {
	digits := [4]byte{}
	for i := 3; i >= 0; i-- {
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[:])
}
