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

import "context"

// LinkClass says what protects a link.
type LinkClass string

// Channel is an established, encrypted and mutually authenticated link to a
// paired device. It exists only once the handshake is done: whoever runs the
// handshake makes the Channel, and everything after it works with the Channel
// and does not know which protocol protects the link.
//
// A Channel adds no locking and no time limits of its own. Calls that send
// must not overlap each other, nor calls that receive; one sender and one
// receiver may run at the same time.
type Channel interface {
	// Send protects message and hands it to the transport. It takes message
	// over and wipes it as soon as it is protected, before the transport has
	// to wait for the peer, because a message can carry key material. A
	// message that could not be protected fails with a *SealError; any other
	// error is the transport's own.
	Send(ctx context.Context, message []byte) error

	// Receive returns the next message of the peer. A message that arrived
	// but could not be opened fails with an *OpenError; any other error is
	// the transport's own.
	Receive(ctx context.Context) ([]byte, error)

	// SendAndReceive sends message and returns the next message of the peer,
	// as one operation of the transport. Its errors are those of Send and
	// Receive.
	SendAndReceive(ctx context.Context, message []byte) ([]byte, error)

	// MaxMessageSize is the size of the largest message Send can protect.
	MaxMessageSize() int

	// ChannelBinding returns the value that ties a proof to this link. Both
	// ends derive the same bytes.
	ChannelBinding() ([]byte, error)

	// ComparisonCode returns the short code the user compares with the one
	// the other device shows while pairing.
	ComparisonCode() (string, error)

	// LocalKey returns the public key this side proved in the handshake.
	LocalKey() []byte

	// PeerKey returns the public key the peer proved in the handshake.
	PeerKey() []byte

	// Class says what protects the link.
	Class() LinkClass

	// Close closes the transport under the link.
	Close() error
}

// SealError reports a message that the channel could not protect, so nothing
// of it was sent. It reads as its cause.
type SealError struct {
	Err error
}

func (e *SealError) Error() string { return e.Err.Error() }

// Unwrap returns the cause.
func (e *SealError) Unwrap() error { return e.Err }

// OpenError reports a message that arrived but that the channel could not
// open. The transport under the channel still works. It reads as its cause.
type OpenError struct {
	Err error

	// Message is the message as it arrived, still protected, for a log. It
	// is nil when the channel does not see it.
	Message []byte
}

func (e *OpenError) Error() string { return e.Err.Error() }

// Unwrap returns the cause.
func (e *OpenError) Unwrap() error { return e.Err }
