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

package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// earlyDataExtension is the early_data extension (type 42) with an empty
// body, as a client that offers early data puts it in its ClientHello.
var earlyDataExtension = []byte{0x00, 0x2a, 0x00, 0x00}

// clientHelloWithEarlyData checks that b is exactly one handshake record
// that holds one ClientHello and, when add is true, returns a copy with
// the early_data extension appended and the record, handshake and
// extensions lengths raised to match.
func clientHelloWithEarlyData(b []byte, add bool) ([]byte, error) {
	const recordHeader, handshakeHeader = 5, 4
	if len(b) < recordHeader+handshakeHeader || b[0] != 0x16 {
		return nil, errors.New("not a handshake record")
	}
	recordLen := int(b[3])<<8 | int(b[4])
	if recordHeader+recordLen != len(b) {
		return nil, fmt.Errorf("write holds %d bytes, the record %d", len(b)-recordHeader, recordLen)
	}
	hs := b[recordHeader:]
	if hs[0] != 0x01 {
		return nil, fmt.Errorf("handshake message type %d is not a ClientHello", hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if handshakeHeader+hsLen != len(hs) {
		return nil, fmt.Errorf("record holds %d bytes, the ClientHello %d", len(hs)-handshakeHeader, hsLen)
	}

	// legacy_version and random, then three length-prefixed vectors:
	// session ID (1-byte length), cipher suites (2), compression (1).
	p := handshakeHeader + 2 + 32
	for _, width := range []int{1, 2, 1} {
		if p+width > len(hs) {
			return nil, errors.New("ClientHello ends early")
		}
		n := int(hs[p])
		if width == 2 {
			n = n<<8 | int(hs[p+1])
		}
		p += width + n
	}
	if p+2 > len(hs) {
		return nil, errors.New("ClientHello has no extensions")
	}
	extLen := int(hs[p])<<8 | int(hs[p+1])
	if p+2+extLen != len(hs) {
		return nil, errors.New("the extensions do not end the ClientHello")
	}
	if !add {
		return b, nil
	}

	out := append(append([]byte(nil), b...), earlyDataExtension...)
	grow := len(earlyDataExtension)
	put16 := func(at, v int) { out[at], out[at+1] = byte(v>>8), byte(v) }
	put16(3, recordLen+grow)
	out[recordHeader+1] = byte((hsLen + grow) >> 16)
	put16(recordHeader+2, hsLen+grow)
	put16(recordHeader+p, extLen+grow)
	return out, nil
}

// earlyDataConn is a client net.Conn whose first Write, the ClientHello,
// gets the early_data extension when add is true. A Go client cannot send
// that extension over TCP, so the test adds it to the bytes.
type earlyDataConn struct {
	net.Conn
	add      bool
	wrote    bool
	helloErr error
}

func (c *earlyDataConn) Write(b []byte) (int, error) {
	if c.wrote {
		return c.Conn.Write(b)
	}
	c.wrote = true
	out, err := clientHelloWithEarlyData(b, c.add)
	if err != nil {
		c.helloErr = err
		return 0, err
	}
	if _, err := c.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(b), nil
}

// handshakeWithEarlyData dials addr, runs a TLS handshake through an
// earlyDataConn and, when it completes, reads one byte so that a refusal
// sent after the client's Finished reaches the client too.
func handshakeWithEarlyData(t *testing.T, addr string, cfg *tls.Config, add bool) error {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	wrapped := &earlyDataConn{Conn: raw, add: add}
	conn := tls.Client(wrapped, cfg)
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	err = conn.Handshake()
	if wrapped.helloErr != nil {
		t.Fatalf("the first write is not one ClientHello record: %v", wrapped.helloErr)
	}
	if !wrapped.wrote {
		t.Fatal("the client wrote no ClientHello")
	}
	if err != nil {
		return err
	}
	_, err = conn.Read(make([]byte, 1))
	return err
}

// TestServer_EarlyDataRefused shows that the agent server refuses a
// ClientHello that offers early data, and still answers an enrolled agent
// afterwards.
func TestServer_EarlyDataRefused(t *testing.T) {
	certs := generateTestCerts(t)
	server := startMTLSTestServer(t, certs)

	cfg := productClientTLSConfig(t, certs, server.Addr())
	cfg.NextProtos = []string{"h2"}

	err := handshakeWithEarlyData(t, server.Addr(), cfg, true)
	if err == nil {
		t.Fatal("the server completed a handshake whose ClientHello offers early data")
	}
	// crypto/tls exports no typed error for an alert received over TCP,
	// so the check is on the alert's text.
	if !strings.Contains(err.Error(), "unsupported extension") {
		t.Fatalf("want the server's unsupported extension alert, got %v", err)
	}

	t.Run("control: the same ClientHello without early data", func(t *testing.T) {
		if err := handshakeWithEarlyData(t, server.Addr(), cfg, false); err != nil {
			t.Fatalf("handshake without early data: %v", err)
		}
	})

	t.Run("an enrolled agent is still answered", func(t *testing.T) {
		client, err := NewClient(testTLSClientConfig(certs, server.Addr()), testLogger())
		if err != nil {
			t.Fatalf("failed to create client: %v", err)
		}
		if err := client.Connect(context.Background()); err != nil {
			t.Fatalf("connect failed: %v", err)
		}
		defer func() { _ = client.Disconnect() }()
		if err := invokeUnknown(t, client.Connection()); status.Code(err) != codes.Unimplemented {
			t.Fatalf("expected Unimplemented, got %v", err)
		}
	})
}
