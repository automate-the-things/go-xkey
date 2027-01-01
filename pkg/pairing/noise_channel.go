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
	"context"

	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// LinkClassNoise is a link protected by a Noise XX session.
const LinkClassNoise LinkClass = "noise"

// MessageTransport carries whole messages for a channel. Every
// pairingproto.Transport is one.
type MessageTransport interface {
	Send(ctx context.Context, message []byte) error
	Receive(ctx context.Context) ([]byte, error)
	SendAndReceive(ctx context.Context, message []byte) ([]byte, error)
	Close() error
}

// NoiseChannel is the Channel over a Noise session. Each message is one Noise
// transport message in one message of the transport.
type NoiseChannel struct {
	transport MessageTransport
	session   *bootstrap.NoiseSession
}

var _ Channel = (*NoiseChannel)(nil)

// NewNoiseChannel returns the channel over session, whose handshake is
// complete, and the transport that carried the handshake.
func NewNoiseChannel(transport MessageTransport, session *bootstrap.NoiseSession) *NoiseChannel {
	return &NoiseChannel{transport: transport, session: session}
}

// Send implements Channel.
func (c *NoiseChannel) Send(ctx context.Context, message []byte) error {
	ciphertext, err := c.seal(message)
	if err != nil {
		return err
	}
	return c.transport.Send(ctx, ciphertext)
}

// Receive implements Channel.
func (c *NoiseChannel) Receive(ctx context.Context) ([]byte, error) {
	ciphertext, err := c.transport.Receive(ctx)
	if err != nil {
		return nil, err
	}
	return c.open(ciphertext)
}

// SendAndReceive implements Channel.
func (c *NoiseChannel) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	ciphertext, err := c.seal(message)
	if err != nil {
		return nil, err
	}
	reply, err := c.transport.SendAndReceive(ctx, ciphertext)
	if err != nil {
		return nil, err
	}
	return c.open(reply)
}

// MaxMessageSize implements Channel.
func (c *NoiseChannel) MaxMessageSize() int { return bootstrap.NoiseMaxMessageSize }

// ChannelBinding implements Channel. It is the domain-separated SHA-256 of
// both static public keys and the identity-exchange prologue (#129).
func (c *NoiseChannel) ChannelBinding() ([]byte, error) {
	return pairingproto.AttestChannelBinding(c.session)
}

// ComparisonCode implements Channel: a short, human-comparable code from the
// channel binding, for the operator to visually compare against the same
// value the phone displays during pairing (go-xkms#1306).
//
// It reuses the channel binding rather than deriving a second value: both
// answer the same question -- "do these two static keys belong to each
// other?" -- and the binding already commits to exactly that, symmetrically on
// both sides of the handshake. Binding to the identity static keys rather than
// the handshake's ephemeral contributions is deliberate, not a shortcut: an
// active MITM in the unauthenticated first-pairing XX handshake must present
// ITS OWN static key to each side (it does not hold either party's private
// key), so the two victims' independently computed codes would differ --
// exactly the mismatch this code exists to make visible.
func (c *NoiseChannel) ComparisonCode() (string, error) {
	binding, err := c.ChannelBinding()
	if err != nil {
		return "", err
	}
	return formatShortAuthString(binding), nil
}

// LocalKey implements Channel: the Noise static public key of this side.
func (c *NoiseChannel) LocalKey() []byte { return c.session.LocalStaticPublicKey() }

// PeerKey implements Channel: the Noise static public key of the peer.
func (c *NoiseChannel) PeerKey() []byte { return c.session.RemoteStaticPublicKey() }

// Class implements Channel.
func (c *NoiseChannel) Class() LinkClass { return LinkClassNoise }

// Close implements Channel.
func (c *NoiseChannel) Close() error { return c.transport.Close() }

// seal encrypts message and wipes it, whether or not that worked.
func (c *NoiseChannel) seal(message []byte) ([]byte, error) {
	ciphertext, err := c.session.Encrypt(message)
	secure.Wipe(message)
	if err != nil {
		return nil, &SealError{Err: err}
	}
	return ciphertext, nil
}

func (c *NoiseChannel) open(ciphertext []byte) ([]byte, error) {
	message, err := c.session.Decrypt(ciphertext)
	if err != nil {
		return nil, &OpenError{Err: err, Message: ciphertext}
	}
	return message, nil
}
