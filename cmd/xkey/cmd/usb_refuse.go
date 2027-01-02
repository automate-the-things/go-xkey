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
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

// ErrXKMSdUSBNotCarried indicates that a command was given a usb:// server URL
// and does not work with a phone over USB.
var ErrXKMSdUSBNotCarried = errors.New("xkmsd: this command does not work with a usb:// server URL")

// usbRoutePhone is the route of a command that works on the phone itself.
const usbRoutePhone = "the phone over Bluetooth (xkey device)"

// usbRouteBridge is the route of the phone bridge, which takes only a socket.
const usbRouteBridge = "a Unix socket path in xkmsd.address"

// usbRouteHostPort is the route of a command that takes no URL.
const usbRouteHostPort = "a host:port address"

// usbCarriedVerbs are the commands a phone over USB can answer, by their path
// below the root command. The two groups are in the set because the client
// factories resolve the server address with the group command.
var usbCarriedVerbs = map[string]bool{
	"password":               true,
	"password add":           true,
	"password get":           true,
	"password list":          true,
	"password lock":          true,
	"password remove":        true,
	"password status":        true,
	"password unlock":        true,
	"password vault enroll":  true,
	"password vault recover": true,
	"password vault remove":  true,
	"password vault rotate":  true,
	"password vault status":  true,

	"platform-store":        true,
	"platform-store delete": true,
	"platform-store get":    true,
	"platform-store list":   true,
	"platform-store put":    true,
	"platform-store reseal": true,
	"platform-store status": true,
}

// usbRefusedSharedVerbs are the commands that read the shared server address
// (resolveXKMSdURL) and cannot use a phone over USB. A command in neither set
// reads no shared address, so a usb:// URL there is as unread as any other.
var usbRefusedSharedVerbs = map[string]bool{
	"agent approve": true,
	"agent code":    true,
	"agent pending": true,
	"agent reject":  true,
	"agent remove":  true,
	"agent start":   true,

	"ca bundle":           true,
	"ca check-revocation": true,
	"ca crl":              true,
	"ca info":             true,
	"ca issue":            true,
	"ca revoke":           true,
	"ca sign-csr":         true,

	"device enroll":       true,
	"device enroll-phone": true,

	"fido2 provision-attestation": true,

	"git-signing enable": true,

	"key ota-image create": true,
	"key ota-image export": true,
	"key ota-image rotate": true,
	"key ota-image sign":   true,

	"oidc import":           true,
	"oidc login":            true,
	"oidc logout":           true,
	"oidc providers add":    true,
	"oidc providers list":   true,
	"oidc providers remove": true,
	"oidc refresh":          true,
	"oidc token":            true,

	"password access-mode": true,

	"provision": true,

	"ssh authorized-keys add":    true,
	"ssh authorized-keys list":   true,
	"ssh authorized-keys remove": true,
	"ssh connect":                true,
	"ssh console":                true,
	"ssh host-keys add":          true,
	"ssh host-keys list":         true,
	"ssh host-keys remove":       true,
	"ssh keys delete":            true,
	"ssh keys export":            true,
	"ssh keys generate":          true,
	"ssh keys get":               true,
	"ssh keys import":            true,
	"ssh keys list":              true,
	"ssh profile get":            true,

	"tpm authority rotate":   true,
	"tpm policy auto-unseal": true,
	"tpm policy create":      true,
	"tpm policy delete":      true,
	"tpm policy describe":    true,
	"tpm policy get":         true,
	"tpm policy key":         true,
	"tpm policy list":        true,
	"tpm policy objects":     true,
	"tpm policy revoke":      true,
	"tpm policy update":      true,
	"tpm policy verify":      true,

	"trust add":             true,
	"trust bootstrap":       true,
	"trust classify":        true,
	"trust fetch":           true,
	"trust import-platform": true,
	"trust install":         true,
	"trust list":            true,
	"trust remove":          true,
	"trust show":            true,
	"trust uninstall":       true,
}

// usbLateSharedVerbs are the refused commands that read the shared address only
// for a key of the server, which a saved profile can decide. sshServerEndpoint
// refuses for them, before the token step.
var usbLateSharedVerbs = map[string]bool{
	"ssh connect": true,
	"ssh console": true,
}

// usbPhoneVerbs are the refused commands whose target is the phone.
var usbPhoneVerbs = map[string]bool{
	"device enroll-phone": true,
}

// USBRefusalError reports a command that was given a usb:// server URL and
// cannot use it. It does not hold the URL.
type USBRefusalError struct {
	// Command is the command that refused, without the program name.
	Command string
	// Route names the way that works.
	Route string
}

// Error implements the error interface.
func (e *USBRefusalError) Error() string {
	text := ErrXKMSdUSBNotCarried.Error()
	if e.Command != "" {
		text += ": " + e.Command
	}
	return text + ": use " + e.Route
}

// Unwrap returns ErrXKMSdUSBNotCarried.
func (e *USBRefusalError) Unwrap() error {
	return ErrXKMSdUSBNotCarried
}

// refuseUSBURL returns a *USBRefusalError when rawURL has the usb scheme and
// cmd is not a carried command. Only the scheme counts: a malformed usb URL is
// refused too. A nil cmd is not carried.
func refuseUSBURL(cmd *cobra.Command, rawURL string) error {
	if !isUSBURL(strings.TrimSpace(rawURL)) {
		return nil
	}
	verb := usbVerb(cmd)
	if usbCarriedVerbs[verb] {
		return nil
	}
	route := "a server URL of one of " + xkmsdSupportedSchemes()
	if usbPhoneVerbs[verb] {
		// The server is the certificate authority, which USB never reaches.
		route = usbRoutePhone + " with " + route
	}
	return &USBRefusalError{Command: verb, Route: route}
}

// refuseUSBHostPort is refuseUSBURL for a command that takes a host:port
// address, where usb can be the name of a host: usb:9443 is no usb URL.
func refuseUSBHostPort(cmd *cobra.Command, address string) error {
	address = strings.TrimSpace(address)
	if !isUSBURL(address) {
		return nil
	}
	if _, port, err := net.SplitHostPort(address); err == nil {
		if _, err := strconv.ParseUint(port, 10, 16); err == nil {
			return nil
		}
	}
	return &USBRefusalError{Command: usbVerb(cmd), Route: usbRouteHostPort}
}

// refuseSharedUSBURL is refuseUSBURL for the shared server address, before the
// command runs. A command that will not read the address does not refuse.
func refuseSharedUSBURL(cmd *cobra.Command) error {
	verb := usbVerb(cmd)
	if !usbRefusedSharedVerbs[verb] || usbLateSharedVerbs[verb] {
		return nil
	}
	localFlag, serverWins := "local", strings.HasPrefix(verb, "ssh ")
	if verb == "git-signing enable" {
		// Its --local is the repository, not the store.
		localFlag, serverWins = gitSigningLocalStoreFlag, true
	}
	// The order of sshServerEndpoint: --server wins over the local store and the
	// shared address. device enroll has a --server too and reads both.
	if server := strings.TrimSpace(commandFlagString(cmd, "server")); serverWins && server != "" {
		return refuseUSBURL(cmd, server)
	}
	// oidc import has the group's --local and uses the server all the same.
	if local, err := commandFlagBool(cmd, localFlag); err == nil && local && verb != "oidc import" {
		return nil
	}
	return refuseUSBURL(cmd, resolveXKMSdURL())
}

// usbVerb returns the path of cmd below the root command, or an empty string
// for the root command and for nil.
func usbVerb(cmd *cobra.Command) string {
	if cmd == nil {
		return ""
	}
	_, verb, _ := strings.Cut(cmd.CommandPath(), " ")
	return verb
}
