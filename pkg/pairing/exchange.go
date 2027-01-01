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

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// InlineExchange builds an RPCExchange over an already-established channel,
// for a caller that normally acts as the RESPONDER on a connection (it reacts to the peer's requests) but needs
// to issue exactly one request of its own -- a live attestation challenge,
// most commonly -- before it starts reacting.
//
// It encodes and sends req, then decodes whatever the channel receives next
// as the matching response. This is deliberately NOT a general bidirectional multiplexer like MessageRouter:
// it assumes nothing else is reading the connection concurrently, so it must
// only be used in the narrow window between a connection's handshake
// completing and its normal request-serving loop starting -- exactly where
// TCPPairingServer and BLEPeripheral call it.
func InlineExchange(channel Channel) pairingproto.RPCExchange {
	return func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
		plaintext, err := pairingproto.EncodeRequest(req)
		if err != nil {
			return nil, err
		}
		responsePlaintext, err := channel.SendAndReceive(ctx, plaintext)
		if err != nil {
			return nil, err
		}
		return pairingproto.DecodeResponse(responsePlaintext)
	}
}
