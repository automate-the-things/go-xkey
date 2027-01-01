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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	errPlainSend   = errors.New("plain channel: send failed")
	errPlainClosed = errors.New("plain channel: closed")
	errPlainOpen   = errors.New("plain channel: message cannot be opened")
)

// plainChannel is a Channel with no protection at all: what one end sends,
// the other receives. It stands for any implementation of the interface.
type plainChannel struct {
	out     chan<- []byte
	in      <-chan []byte
	done    chan struct{}
	once    *sync.Once
	sendErr error
	// unopened makes the next Receive meet a message it cannot open.
	unopened bool
}

var _ Channel = (*plainChannel)(nil)

// newPlainChannels returns the two ends of one link.
func newPlainChannels() (near, far *plainChannel) {
	a, b := make(chan []byte, 8), make(chan []byte, 8)
	done, once := make(chan struct{}), &sync.Once{}
	return &plainChannel{out: a, in: b, done: done, once: once},
		&plainChannel{out: b, in: a, done: done, once: once}
}

func (c *plainChannel) Send(_ context.Context, message []byte) error {
	if c.sendErr != nil {
		return c.sendErr
	}
	c.out <- bytes.Clone(message)
	return nil
}

func (c *plainChannel) Receive(ctx context.Context) ([]byte, error) {
	if c.unopened {
		c.unopened = false
		return nil, &OpenError{Err: errPlainOpen}
	}
	select {
	case message := <-c.in:
		return message, nil
	case <-c.done:
		return nil, errPlainClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *plainChannel) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	if err := c.Send(ctx, message); err != nil {
		return nil, err
	}
	return c.Receive(ctx)
}

func (c *plainChannel) MaxMessageSize() int             { return 4096 }
func (c *plainChannel) ChannelBinding() ([]byte, error) { return []byte("plain"), nil }
func (c *plainChannel) ComparisonCode() (string, error) { return "0000-0000-0000", nil }
func (c *plainChannel) LocalKey() []byte                { return nil }
func (c *plainChannel) PeerKey() []byte                 { return nil }
func (c *plainChannel) Class() LinkClass                { return "plain" }
func (c *plainChannel) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

// methodEcho answers a request with the name of its method.
type methodEcho struct{}

func (methodEcho) HandleRequest(_ context.Context, req *pairingproto.Request) *pairingproto.Response {
	result, err := json.Marshal(map[string]string{"echo": req.Method})
	if err != nil {
		return nil
	}
	return &pairingproto.Response{JSONRPC: "2.0", ID: req.ID, Generation: req.Generation, Result: result}
}

func TestMessageRouter_OverAnyChannel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	near, far := newPlainChannels()
	near.unopened = true
	nearRouter := NewMessageRouter(near, methodEcho{}, testLogger())
	farRouter := NewMessageRouter(far, methodEcho{}, testLogger())
	nearRouter.Start()
	farRouter.Start()

	// Both directions at the same time over the one link. The near end first
	// meets a message it cannot open, which must not end its loop.
	for name, router := range map[string]*MessageRouter{"near": nearRouter, "far": farRouter} {
		resp, err := router.SendRequest(ctx, pairingproto.NewRequest("test."+name, nil))
		require.NoError(t, err, name)
		result, err := pairingproto.DecodeResult[map[string]string](resp)
		require.NoError(t, err, name)
		assert.Equal(t, "test."+name, (*result)["echo"])
	}

	// A link that drops ends the request that waits on it.
	silent, peer := newPlainChannels()
	waiting := NewMessageRouter(silent, nil, testLogger())
	waiting.Start()
	failed := make(chan error, 1)
	go func() {
		_, err := waiting.SendRequest(ctx, pairingproto.NewRequest("test.dropped", nil))
		failed <- err
	}()
	_, err := peer.Receive(ctx)
	require.NoError(t, err, "the request must reach the peer before the link drops")
	require.NoError(t, peer.Close())
	require.ErrorIs(t, <-failed, errPlainClosed)

	// An error of the sending side reaches the caller too.
	refusing, _ := newPlainChannels()
	refusing.sendErr = errPlainSend
	_, err = NewMessageRouter(refusing, nil, testLogger()).
		SendRequest(ctx, pairingproto.NewRequest("test.refused", nil))
	require.ErrorIs(t, err, errPlainSend)

	require.NoError(t, near.Close())
}

func TestInlineExchange_OverAnyChannel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	near, far := newPlainChannels()
	for name, ends := range map[string][2]*plainChannel{"near asks": {near, far}, "far asks": {far, near}} {
		asker, answerer := ends[0], ends[1]
		answered := make(chan error, 1)
		go func() {
			message, err := answerer.Receive(ctx)
			if err != nil {
				answered <- err
				return
			}
			req, err := pairingproto.DecodeRequest(message)
			if err != nil {
				answered <- err
				return
			}
			reply, err := pairingproto.EncodeResponse(req.ID, req.Generation, map[string]string{"echo": req.Method})
			if err != nil {
				answered <- err
				return
			}
			answered <- answerer.Send(ctx, reply)
		}()

		req := pairingproto.NewRequest("test.inline", nil)
		resp, err := InlineExchange(asker)(ctx, req)
		require.NoError(t, err, name)
		require.NoError(t, <-answered, name)
		assert.Equal(t, req.ID, resp.ID, name)
	}

	near.sendErr = errPlainSend
	_, err := InlineExchange(near)(ctx, pairingproto.NewRequest("test.inline", nil))
	require.ErrorIs(t, err, errPlainSend)

	near.sendErr = nil
	near.unopened = true
	_, err = InlineExchange(near)(ctx, pairingproto.NewRequest("test.inline", nil))
	require.ErrorIs(t, err, errPlainOpen)

	require.NoError(t, near.Close())
	_, err = InlineExchange(near)(ctx, pairingproto.NewRequest("test.inline", nil))
	require.ErrorIs(t, err, errPlainClosed)
}

func TestNoiseChannel_BindingAndCodeUnchanged(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	ctx := context.Background()
	initiator, responder := newHandshakenSessionPairForTest(t)
	laptopEnd, phoneEnd := newPipeTransports()
	laptop, phone := NewNoiseChannel(laptopEnd, initiator), NewNoiseChannel(phoneEnd, responder)

	want, err := pairingproto.AttestChannelBinding(initiator)
	require.NoError(t, err)
	code := formatShortAuthString(want)
	for name, channel := range map[string]Channel{"laptop": laptop, "phone": phone} {
		binding, err := channel.ChannelBinding()
		require.NoError(t, err, name)
		assert.Equal(t, want, binding, name)
		got, err := channel.ComparisonCode()
		require.NoError(t, err, name)
		assert.Equal(t, code, got, name)
		assert.Equal(t, LinkClassNoise, channel.Class(), name)
	}
	assert.Regexp(t, sasFormatPattern, code)
	assert.Equal(t, initiator.LocalStaticPublicKey(), phone.PeerKey())
	assert.Equal(t, responder.LocalStaticPublicKey(), laptop.PeerKey())
	assert.Equal(t, laptop.LocalKey(), phone.PeerKey())

	// A plain session at the other end reads what the channel sends.
	message := []byte("one message")
	require.NoError(t, laptop.Send(ctx, message))
	assert.Equal(t, make([]byte, len(message)), message, "the channel wipes what it has encrypted")
	ciphertext, err := phoneEnd.Receive(ctx)
	require.NoError(t, err)
	plaintext, err := responder.Decrypt(ciphertext)
	require.NoError(t, err)
	assert.Equal(t, "one message", string(plaintext))

	// And the channel reads what a plain session sends.
	ciphertext, err = responder.Encrypt([]byte("one answer"))
	require.NoError(t, err)
	require.NoError(t, phoneEnd.Send(ctx, ciphertext))
	got, err := laptop.Receive(ctx)
	require.NoError(t, err)
	assert.Equal(t, "one answer", string(got))
}

func TestNoiseChannel_TellsItsErrorsFromTheTransports(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	ctx := context.Background()
	laptop, _ := setupHandshakedNoiseSessions(t)

	sent := false
	channel := NewNoiseChannel(funcTransport{
		send:    func(context.Context, []byte) error { sent = true; return errExchangeSend },
		receive: func(context.Context) ([]byte, error) { return []byte("not a noise message, only bytes"), nil },
	}, laptop)

	var seal *SealError
	err := channel.Send(ctx, make([]byte, channel.MaxMessageSize()+1))
	require.ErrorAs(t, err, &seal)
	assert.Equal(t, seal.Err.Error(), err.Error())
	assert.False(t, sent, "a message that is not encrypted must not be sent")

	err = channel.Send(ctx, []byte("x"))
	require.ErrorIs(t, err, errExchangeSend)
	assert.False(t, errors.As(err, &seal), "a transport error is not an error of the channel")

	var open *OpenError
	_, err = channel.Receive(ctx)
	require.ErrorAs(t, err, &open)
	assert.Equal(t, open.Err.Error(), err.Error())
}
