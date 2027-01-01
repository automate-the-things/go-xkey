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

//go:build ble

package phone

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// gatedWriter is a captureWriter whose writes wait until release is closed.
// It closes entered when the first write arrives.
type gatedWriter struct {
	*captureWriter
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (w *gatedWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.release
	return w.captureWriter.Write(p)
}

// TestBLEPeripheral_WipesTheRequestBeforeTheNotifyEnds proves the decrypted
// request does not stay in memory for as long as the notification of the
// response waits, and that the phone still gets the right response.
func TestBLEPeripheral_WipesTheRequestBeforeTheNotifyEnds(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}
	for name, tt := range blockedWriteCases() {
		t.Run(name, func(t *testing.T) {
			handler := &keepingHandler{respond: tt.respond, kept: make(chan keptPlaintexts, 1)}
			writer := &gatedWriter{
				captureWriter: newCaptureWriter(),
				entered:       make(chan struct{}),
				release:       make(chan struct{}),
			}
			p := newTestPeripheral(t, handler, writer)
			initiator := establishSession(t, p)
			encrypted, err := initiator.Encrypt([]byte(blockedWriteRequest))
			require.NoError(t, err)
			fragments, err := p.fragmenter.Fragment(encrypted)
			require.NoError(t, err)
			for _, fragment := range fragments {
				p.incomingData <- fragment
			}

			processed := make(chan error, 1)
			go func() {
				_, err := p.processRequest(context.Background(), p.channel())
				processed <- err
			}()
			var release sync.Once
			open := func() { release.Do(func() { close(writer.release) }) }
			t.Cleanup(open)

			waitFor(t, writer.entered, "the notification of the response")
			requireWiped(t, waitFor(t, handler.kept, "the handler"))

			open()
			require.NoError(t, waitFor(t, processed, "the request"))
			plaintext, err := initiator.Decrypt(writer.reassemble(t))
			require.NoError(t, err)
			require.Contains(t, string(plaintext), tt.want)
		})
	}
}
