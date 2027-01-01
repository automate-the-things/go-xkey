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

package sharecustody

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// maxNameLength is the longest name of a holding, in bytes. The name is part
// of a storage key, which a file backend uses as a file name.
const maxNameLength = 128

// Holding is one share that this xkey keeps for a holder, as the sealed
// envelope that the server gave out. The share itself is never part of it.
//
// The exported fields are what a view may show. The envelope is reachable
// through Envelope only: no text, JSON or log form of a Holding contains it.
type Holding struct {
	// Name is the user's name for the holding.
	Name string `json:"name"`
	// Server is the address of the server that gave out the share.
	Server string `json:"server"`
	// Scope is the barrier the share belongs to, as go-qrdb writes it.
	Scope string `json:"scope"`
	// Domain is the key that the share reconstructs.
	Domain string `json:"domain"`
	// Username is the holder's user name on the server.
	Username string `json:"username"`
	// ShareIndex is the position of the share in its set, from 1.
	ShareIndex int `json:"share_index"`
	// Suite names the suite the envelope is sealed with.
	Suite string `json:"suite"`
	// StoredAt is when the holding was made.
	StoredAt time.Time `json:"stored_at"`

	// envelope returns a copy of the bytes. It is a function because fmt and
	// reflection print a function as an address: a field that holds the bytes,
	// or a pointer to them, is printed where fmt does not call String.
	envelope func() []byte
}

// sealedEnvelope returns the envelope field for raw.
func sealedEnvelope(raw []byte) func() []byte {
	kept := bytes.Clone(raw)
	return func() []byte { return bytes.Clone(kept) }
}

// NewHolding returns the holding of a claimed envelope. The scope, the domain,
// the holder, the index and the suite are those of the envelope. Bytes that
// are not a sealed envelope are refused with ErrInvalidEnvelope.
func NewHolding(name, server string, envelope []byte, storedAt time.Time) (*Holding, error) {
	header, err := qrdb.ParseShareEnvelope(envelope)
	if err != nil {
		// The cause is left out: it can quote the input, which may be a share.
		return nil, ErrInvalidEnvelope
	}
	h := &Holding{
		Name:       name,
		Server:     server,
		Scope:      header.Scope,
		Domain:     string(header.Domain),
		Username:   header.Holder,
		ShareIndex: header.ShareIndex,
		Suite:      header.KEM,
		StoredAt:   storedAt,
		envelope:   sealedEnvelope(envelope),
	}
	if err := h.Validate(); err != nil {
		return nil, err
	}
	return h, nil
}

// Validate reports whether every field that a holding needs is there and can
// be shown on a terminal.
func (h *Holding) Validate() error {
	if h == nil {
		return ErrInvalidHolding
	}
	for _, f := range []struct{ field, value string }{
		{"name", h.Name},
		{"server", h.Server},
		{"scope", h.Scope},
		{"domain", h.Domain},
		{"username", h.Username},
		{"suite", h.Suite},
	} {
		if err := validateText(f.field, f.value); err != nil {
			return err
		}
	}
	if len(h.Name) > maxNameLength {
		return &HoldingFieldError{Field: "name", Reason: fmt.Sprintf("is longer than %d bytes", maxNameLength)}
	}
	if u, err := url.Parse(h.Server); err != nil {
		return &HoldingFieldError{Field: "server", Reason: "is not an address"}
	} else if u.User != nil {
		return &HoldingFieldError{Field: "server", Reason: "must not contain a user name or a password"}
	}
	if h.ShareIndex < 1 {
		return &HoldingFieldError{Field: "share index", Reason: "must be 1 or more"}
	}
	if len(h.Envelope()) == 0 {
		return ErrInvalidEnvelope
	}
	return nil
}

// validateText refuses a value that is empty, that starts or ends with a
// space, or that has a character without a visible form.
func validateText(field, value string) error {
	switch {
	case value == "":
		return &HoldingFieldError{Field: field, Reason: "is required"}
	case !utf8.ValidString(value):
		return &HoldingFieldError{Field: field, Reason: "must be valid UTF-8"}
	case strings.TrimSpace(value) != value:
		return &HoldingFieldError{Field: field, Reason: "must not start or end with a space"}
	case strings.ContainsFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }):
		return &HoldingFieldError{Field: field, Reason: "must have visible characters only"}
	}
	return nil
}

// Envelope returns a copy of the sealed envelope, as the server gave it out.
func (h *Holding) Envelope() []byte {
	if h == nil || h.envelope == nil {
		return nil
	}
	return h.envelope()
}

// String describes the holding without its envelope.
func (h Holding) String() string {
	return fmt.Sprintf("holding %q: share %d of holder %q, server %q, scope %q, domain %q, suite %q",
		h.Name, h.ShareIndex, h.Username, h.Server, h.Scope, h.Domain, h.Suite)
}
