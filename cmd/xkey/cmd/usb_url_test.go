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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// usbURLCase is a well-formed usb URL and the target it names.
type usbURLCase struct {
	name string
	raw  string
	want usbTarget
}

func runUSBURLCases(t *testing.T, tests []usbURLCase) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.True(t, isUSBURL(tt.raw))
			got, err := parseUSBURL(tt.raw)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseUSBURL_FirstAccessory(t *testing.T) {
	runUSBURLCases(t, []usbURLCase{
		{"lower case", "usb://", usbTarget{}},
		{"upper case", "USB://", usbTarget{}},
		{"mixed case", "uSb://", usbTarget{}},
	})
}

func TestParseUSBURL_BusAndAddress(t *testing.T) {
	runUSBURLCases(t, []usbURLCase{
		{"one digit", "usb://1:4", usbTarget{bus: 1, address: 4}},
		{"leading zeros", "usb://001:004", usbTarget{bus: 1, address: 4}},
		{"zeros are not octal", "usb://010:011", usbTarget{bus: 10, address: 11}},
		{"lowest", "usb://1:1", usbTarget{bus: 1, address: 1}},
		{"highest", "usb://255:127", usbTarget{bus: 255, address: 127}},
		{"upper case scheme", "USB://3:12", usbTarget{bus: 3, address: 12}},
	})
}

func TestParseUSBURL_Serial(t *testing.T) {
	longest := strings.Repeat("a", 126)
	runUSBURLCases(t, []usbURLCase{
		{"case kept", "usb://serial/R5CTabcXYZ", usbTarget{serial: "R5CTabcXYZ"}},
		{"scheme and word in any case", "USB://SeRiAl/AbC", usbTarget{serial: "AbC"}},
		{"one character", "usb://serial/A", usbTarget{serial: "A"}},
		{"126 characters", "usb://serial/" + longest, usbTarget{serial: longest}},
		{"126 characters of two bytes", "usb://serial/" + strings.Repeat("%C3%A9", 126), usbTarget{serial: strings.Repeat("é", 126)}},
		{"63 characters of two UTF-16 units", "usb://serial/" + strings.Repeat("%F0%9F%98%80", 63), usbTarget{serial: strings.Repeat("\U0001F600", 63)}},
		{"encoded space", "usb://serial/AB%20CD", usbTarget{serial: "AB CD"}},
		{"encoded slash", "usb://serial/AB%2FCD", usbTarget{serial: "AB/CD"}},
		{"encoded query and fragment signs", "usb://serial/A%3FB%23C", usbTarget{serial: "A?B#C"}},
		{"plus is not a space", "usb://serial/A+B", usbTarget{serial: "A+B"}},
		{"at sign and colon", "usb://serial/A:B@C", usbTarget{serial: "A:B@C"}},
		{"the word serial", "usb://serial/serial", usbTarget{serial: "serial"}},
	})
}

func TestParseUSBURL_Malformed(t *testing.T) {
	const (
		noSlashes = "want // after the scheme"
		userInfo  = "user information is not allowed"
		query     = "a query is not allowed"
		fragment  = "a fragment is not allowed"
		path      = "a path is allowed only after usb://serial"
		form      = "want usb://, usb://<bus>:<addr> or usb://serial/<serial>"
		bus       = "the bus must be a decimal number from 1 to 255, at most three digits"
		address   = "the address must be a decimal number from 1 to 127, at most three digits"
		missing   = "the serial number is missing"
		segments  = "want one path segment after usb://serial"
		encoding  = "the serial number is not valid percent-encoded text"
		control   = "the serial number has a control character"
		tooLong   = "the serial number is longer than 126 characters"
	)
	tests := []struct {
		name   string
		raw    string
		shown  string // the URL in the error text; empty means raw
		reason string
	}{
		{"scheme only", "usb:", "", noSlashes},
		{"one slash", "usb:/", "", noSlashes},
		{"no slashes", "usb:1:4", "", noSlashes},
		{"no slashes, user information", "usb:me:hunter2@1:4", "usb:xxxxx@1:4", noSlashes},
		{"user", "usb://me@1:4", "usb://xxxxx@1:4", userInfo},
		{"user and password", "usb://me:hunter2@1:4", "usb://xxxxx@1:4", userInfo},
		{"user information, first accessory", "usb://me:hunter2@", "usb://xxxxx@", userInfo},
		{"user information, serial", "usb://me:hunter2@serial/A", "usb://xxxxx@serial/A", userInfo},
		{"password with a slash", "usb://me:hunter2/x@1:4", "usb://xxxxx@1:4", path},
		{"password with an at sign", "usb://me:hunter2@x@1:4", "usb://xxxxx@1:4", userInfo},
		{"password with a question mark", "usb://me:hunter2?x@1:4", "usb://xxxxx@1:4", query},
		{"password with a number sign", "usb://me:hunter2#x@1:4", "usb://xxxxx@1:4", fragment},
		{"query, first accessory", "usb://?a=b", "", query},
		{"query, bus and address", "usb://1:4?a=b", "", query},
		{"query, serial", "usb://serial/A?a=b", "", query},
		{"empty query", "usb://serial/A?", "", query},
		{"fragment, first accessory", "usb://#a", "", fragment},
		{"fragment, bus and address", "usb://1:4#a", "", fragment},
		{"fragment, serial", "usb://serial/A#a", "", fragment},
		{"path, first accessory", "usb:///", "", path},
		{"path, bus and address", "usb://1:4/x", "", path},
		{"trailing slash, bus and address", "usb://1:4/", "", path},
		{"bus only", "usb://1", "", form},
		{"other host", "usb://phone", "", form},
		{"no address", "usb://1:", "", address},
		{"no bus", "usb://:4", "", bus},
		{"signed bus", "usb://+1:4", "", bus},
		{"negative bus", "usb://-1:4", "", bus},
		{"signed address", "usb://1:+4", "", address},
		{"negative address", "usb://1:-4", "", address},
		{"hexadecimal bus", "usb://0x1:4", "", bus},
		{"letter in bus", "usb://a:4", "", bus},
		{"letter in address", "usb://1:f", "", address},
		{"digits that are not ASCII", "usb://١:4", "", bus},
		{"third number", "usb://1:4:5", "", address},
		{"four-digit bus", "usb://0001:4", "", bus},
		{"four-digit address", "usb://1:0004", "", address},
		{"bus 0", "usb://0:4", "", bus},
		{"bus 256", "usb://256:4", "", bus},
		{"address 0", "usb://1:0", "", address},
		{"address 128", "usb://1:128", "", address},
		{"serial without a path", "usb://serial", "", missing},
		{"serial with an empty path", "usb://serial/", "", missing},
		{"two segments", "usb://serial/A/B", "", segments},
		{"trailing slash, serial", "usb://serial/A/", "", segments},
		{"empty first segment", "usb://serial//A", "", segments},
		{"encoded NUL", "usb://serial/A%00", "", control},
		{"encoded line feed", "usb://serial/A%0AB", "", control},
		{"encoded DEL", "usb://serial/A%7F", "", control},
		{"encoded C1 control", "usb://serial/A%C2%9B", "", control},
		{"bad escape", "usb://serial/A%ZZ", "", encoding},
		{"cut escape", "usb://serial/A%2", "", encoding},
		{"not UTF-8", "usb://serial/A%FF", "", encoding},
		{"127 characters", "usb://serial/" + strings.Repeat("a", 127), "", tooLong},
		{"64 characters of two UTF-16 units", "usb://serial/" + strings.Repeat("%F0%9F%98%80", 64), "", tooLong},
		{"long s in the word serial", "usb://\u017Ferial/A", "", path},
		{"escape sequence in the host", "usb://\x1b[2J", `"usb://\x1b[2J"`, form},
		{"line feed in the serial", "usb://serial/A\nB", `"usb://serial/A\nB"`, control},
		{"C1 control in the host", "usb://\u009b2J", `"usb://\u009b2J"`, form},
		{"single C1 byte in the host", "usb://\x9b2J", `"usb://\x9b2J"`, form},
		{"text direction override in the host", "usb://\u202e1:4", `"usb://\u202e1:4"`, bus},
		{"escape sequence after user information", "usb://me:hunter2@\x1b[2J", `"usb://xxxxx@\x1b[2J"`, userInfo},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.True(t, isUSBURL(tt.raw))
			got, err := parseUSBURL(tt.raw)
			assert.Equal(t, usbTarget{}, got)

			var detail *DetailError
			require.ErrorAs(t, err, &detail)
			require.ErrorIs(t, err, ErrXKMSdURLInvalid)
			shown := tt.shown
			if shown == "" {
				shown = tt.raw
			}
			assert.Equal(t, ": "+shown+": "+tt.reason, detail.Detail)
			assert.NotContains(t, err.Error(), "hunter2")
		})
	}
}
