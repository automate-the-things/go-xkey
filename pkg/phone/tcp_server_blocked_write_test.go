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

package phone

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// keepingHandler answers with what respond makes of the request, and hands
// the slices it was given and returned to the test.
type keepingHandler struct {
	respond func(request []byte) ([]byte, error)
	kept    chan keptPlaintexts
}

type keptPlaintexts struct {
	request  []byte
	response []byte
}

func (h *keepingHandler) HandleRequest(_ context.Context, request []byte) ([]byte, error) {
	response, err := h.respond(request)
	h.kept <- keptPlaintexts{request: request, response: response}
	return response, err
}

// blockedWriteCase is one answer a server writes to a peer that does not read.
type blockedWriteCase struct {
	respond func(request []byte) ([]byte, error)
	want    string
}

// blockedWriteRequest is the request of every blockedWriteCase.
const blockedWriteRequest = `{"jsonrpc":"2.0","id":1,"method":"remote.decrypt"}`

// blockedWriteCases are the ways a handler's response can relate to the
// request, for both servers.
func blockedWriteCases() map[string]blockedWriteCase {
	return map[string]blockedWriteCase{
		"own response": {
			respond: func([]byte) ([]byte, error) { return []byte(`{"result":"c2VjcmV0"}`), nil },
			want:    `{"result":"c2VjcmV0"}`,
		},
		"response is a part of the request": {
			respond: func(request []byte) ([]byte, error) { return request[1:16], nil },
			want:    blockedWriteRequest[1:16],
		},
		"handler error": {
			respond: func([]byte) ([]byte, error) { return nil, errors.New("test: handler failed") },
			want:    `"code":-32603`,
		},
	}
}

// requireWiped checks that the handler's slices hold zeros only.
func requireWiped(t *testing.T, kept keptPlaintexts) {
	t.Helper()
	require.Len(t, kept.request, len(blockedWriteRequest))
	require.Equal(t, make([]byte, len(kept.request)), kept.request, "the request must be wiped while the write waits")
	require.Equal(t, make([]byte, len(kept.response)), append([]byte{}, kept.response...), "the response must be wiped while the write waits")
}

// readerConn is a connection of which the test already read a part.
type readerConn struct {
	net.Conn
	reader io.Reader
}

func (c *readerConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// TestTCPPairingServer_WipesTheRequestBeforeTheWriteEnds proves the decrypted
// request does not stay in memory for as long as the client takes to read the
// response, and that the client still gets the right response.
func TestTCPPairingServer_WipesTheRequestBeforeTheWriteEnds(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	for name, tt := range blockedWriteCases() {
		t.Run(name, func(t *testing.T) {
			handler := &keepingHandler{respond: tt.respond, kept: make(chan keptPlaintexts, 1)}
			srv, err := NewTCPPairingServer(&TCPPairingConfig{
				TCPEnabled:     true,
				RequestHandler: handler,
				LiveAttest:     alwaysLiveAttestForTest,
				Logger:         slog.New(slog.DiscardHandler),
			})
			require.NoError(t, err)

			// A write to a pipe waits until the other end has read all of it.
			client, server := net.Pipe()
			require.NoError(t, client.SetDeadline(time.Now().Add(20*time.Second)))
			srv.connSem <- struct{}{}
			srv.wg.Add(1)
			go srv.handleConnection(server)
			t.Cleanup(srv.wg.Wait)
			t.Cleanup(func() { _ = client.Close() })

			session := clientHandshake(t, client)
			encrypted, err := session.Encrypt([]byte(blockedWriteRequest))
			require.NoError(t, err)
			require.NoError(t, tcpSend(client, encrypted))

			// With one byte read, the server is inside the write of the rest.
			first := make([]byte, 1)
			_, err = io.ReadFull(client, first)
			require.NoError(t, err)
			requireWiped(t, <-handler.kept)

			ciphertext, err := tcpReceive(&readerConn{Conn: client, reader: io.MultiReader(bytes.NewReader(first), client)})
			require.NoError(t, err)
			plaintext, err := session.Decrypt(ciphertext)
			require.NoError(t, err)
			require.Contains(t, string(plaintext), tt.want)
		})
	}
}
