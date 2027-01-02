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
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	usbURLScheme     = "usb:"
	usbURLSerialHost = "serial"

	usbMaxBus           = 255
	usbMaxAddress       = 127
	usbMaxNumberDigits  = 3
	usbMaxSerialLength  = 126 // UTF-16 units, as in a USB string descriptor
	usbRedactedUserInfo = "xxxxx"
)

// usbTarget is the USB device a usb:// server URL names: the device with
// serial when it is set, the device at bus and address when they are set, and
// the first accessory for the zero value.
type usbTarget struct {
	bus     int
	address int
	serial  string
}

// isUSBURL reports whether raw, a server URL without surrounding space, has
// the usb scheme. It does not say that the URL is well formed.
func isUSBURL(raw string) bool {
	return len(raw) >= len(usbURLScheme) && strings.EqualFold(raw[:len(usbURLScheme)], usbURLScheme)
}

// parseUSBURL parses a URL isUSBURL accepts: usb://, usb://<bus>:<addr> or
// usb://serial/<serial>. Any other form is ErrXKMSdURLInvalid with the reason.
// It does not use url.Parse, whose port rules and error text do not fit a bus
// and an address.
func parseUSBURL(raw string) (usbTarget, error) {
	target, reason := parseUSBURLTarget(raw[len(usbURLScheme):])
	if reason != "" {
		return usbTarget{}, &DetailError{
			Err:    ErrXKMSdURLInvalid,
			Detail: ": " + printableUSBURL(redactUSBURL(raw)) + ": " + reason,
		}
	}
	return target, nil
}

// parseUSBURLTarget parses what follows the scheme. A non-empty reason says
// why it is malformed.
func parseUSBURLTarget(opaque string) (target usbTarget, reason string) {
	rest, ok := strings.CutPrefix(opaque, "//")
	if !ok {
		return usbTarget{}, "want // after the scheme"
	}
	if strings.Contains(rest, "#") {
		return usbTarget{}, "a fragment is not allowed"
	}
	if strings.Contains(rest, "?") {
		return usbTarget{}, "a query is not allowed"
	}

	host, path, hasPath := strings.Cut(rest, "/")
	if strings.Contains(host, "@") {
		return usbTarget{}, "user information is not allowed"
	}
	// EqualFold also matches letters outside ASCII, such as U+017F for s. They
	// take more bytes, so the length keeps them out.
	if len(host) == len(usbURLSerialHost) && strings.EqualFold(host, usbURLSerialHost) {
		return parseUSBSerial(path)
	}
	if hasPath {
		return usbTarget{}, "a path is allowed only after usb://serial"
	}
	if host == "" {
		return usbTarget{}, ""
	}
	return parseUSBBusAddress(host)
}

// parseUSBSerial parses the path of usb://serial/<serial>. The segments are
// counted before decoding, so an encoded slash belongs to the serial number.
func parseUSBSerial(path string) (target usbTarget, reason string) {
	if path == "" {
		return usbTarget{}, "the serial number is missing"
	}
	if strings.Contains(path, "/") {
		return usbTarget{}, "want one path segment after usb://serial"
	}
	serial, err := url.PathUnescape(path)
	if err != nil || !utf8.ValidString(serial) {
		return usbTarget{}, "the serial number is not valid percent-encoded text"
	}
	if strings.ContainsFunc(serial, unicode.IsControl) {
		return usbTarget{}, "the serial number has a control character"
	}
	if len(utf16.Encode([]rune(serial))) > usbMaxSerialLength {
		return usbTarget{}, "the serial number is longer than " + strconv.Itoa(usbMaxSerialLength) + " characters"
	}
	return usbTarget{serial: serial}, ""
}

// parseUSBBusAddress parses the host part <bus>:<addr>.
func parseUSBBusAddress(host string) (target usbTarget, reason string) {
	busText, addressText, ok := strings.Cut(host, ":")
	if !ok {
		return usbTarget{}, "want usb://, usb://<bus>:<addr> or usb://serial/<serial>"
	}
	bus, ok := parseUSBNumber(busText, usbMaxBus)
	if !ok {
		return usbTarget{}, "the bus must be a decimal number from 1 to " + strconv.Itoa(usbMaxBus) + ", at most three digits"
	}
	address, ok := parseUSBNumber(addressText, usbMaxAddress)
	if !ok {
		return usbTarget{}, "the address must be a decimal number from 1 to " + strconv.Itoa(usbMaxAddress) + ", at most three digits"
	}
	return usbTarget{bus: bus, address: address}, ""
}

// parseUSBNumber parses one to three decimal digits, leading zeros allowed,
// into a number from 1 to limit.
func parseUSBNumber(text string, limit int) (int, bool) {
	if text == "" || len(text) > usbMaxNumberDigits {
		return 0, false
	}
	number := 0
	for _, digit := range []byte(text) {
		if digit < '0' || digit > '9' {
			return 0, false
		}
		number = number*10 + int(digit-'0')
	}
	return number, number >= 1 && number <= limit
}

// redactUSBURL returns raw for an error text, with everything between the
// scheme and the last @ hidden. A malformed URL can hold a password with any
// character in it, so the @ is looked for in the whole URL.
func redactUSBURL(raw string) string {
	at := strings.LastIndex(raw, "@")
	if at < 0 {
		return raw
	}
	prefix := raw[:len(usbURLScheme)]
	if strings.HasPrefix(raw[len(prefix):], "//") {
		prefix += "//"
	}
	return prefix + usbRedactedUserInfo + raw[at:]
}

// printableUSBURL returns shown as it is when a terminal can print all of it,
// and as a quoted string with escapes when it cannot.
func printableUSBURL(shown string) string {
	notPrintable := func(r rune) bool { return !unicode.IsPrint(r) }
	if utf8.ValidString(shown) && !strings.ContainsFunc(shown, notPrintable) {
		return shown
	}
	return strconv.Quote(shown)
}
