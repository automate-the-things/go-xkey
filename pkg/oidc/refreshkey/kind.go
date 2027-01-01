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

// Package refreshkey describes which key holds the refresh token of an OIDC
// session: none beyond the session store itself, or a key on a paired phone
// that the token is sealed to.
package refreshkey

// Kind names what holds the refresh token of a session.
type Kind string

const (
	// KindStore keeps the refresh token in the session store. It is the
	// default, and the kind of a session that names none.
	KindStore Kind = "store"
	// KindPhone keeps the refresh token only as a Seal to a key on a paired
	// phone.
	KindPhone Kind = "phone"
)

// ParseKind returns the kind s names. s is taken as it is: nothing is
// trimmed and no case is changed. Any value that is not a kind, the empty
// one too, is an *UnknownKindError.
func ParseKind(s string) (Kind, error) {
	switch kind := Kind(s); kind {
	case KindStore, KindPhone:
		return kind, nil
	default:
		return "", &UnknownKindError{Value: s}
	}
}
