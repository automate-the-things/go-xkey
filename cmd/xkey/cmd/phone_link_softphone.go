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

//go:build ble && softphone

// The software-phone build: a test binary that reaches a software phone on
// loopback TCP instead of a real phone over Bluetooth. It replaces the link
// and nothing else -- the Noise identity checks, the stored fingerprint, the
// live attestation and the signer policy run exactly as in a release build.
// No release, development or CLI build tag set holds `softphone`
// (phone_link_test.go reads them and fails if one does).

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

const (
	// softphoneAddrEnv names the software phone's loopback host:port. It is
	// read only in this file, so only a `softphone` build can be pointed at
	// a software phone.
	softphoneAddrEnv = "XKEY_SOFTPHONE_ADDR"

	// softphoneBanner is printed to stderr every time the link is opened.
	softphoneBanner = "SOFTWARE PHONE BUILD: not for use with a real phone"

	// softphoneName is the name discovery reports for the software phone.
	softphoneName = "xkey-softphone"
)

// ErrSoftphoneAddress is returned when XKEY_SOFTPHONE_ADDR is empty, is not
// a host:port, or names anything but a literal loopback IP address.
var ErrSoftphoneAddress = errors.New("software phone: " + softphoneAddrEnv + " must be a loopback IP host:port")

// softphoneBannerOut is where the banner goes; a variable for tests only.
var softphoneBannerOut io.Writer = os.Stderr

// softphoneAddress reads and checks the software phone's address. Only a
// literal loopback IP is accepted: a host name is refused rather than
// resolved, so nothing the resolver says can move the link off this machine.
func softphoneAddress() (string, error) {
	addr := os.Getenv(softphoneAddrEnv)
	if addr == "" {
		return "", fmt.Errorf("%w: it is not set", ErrSoftphoneAddress)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "", fmt.Errorf("%w: %q", ErrSoftphoneAddress, addr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("%w: %q is not a loopback address", ErrSoftphoneAddress, addr)
	}
	return addr, nil
}

// newSoftphoneTCP opens the desktop end of the TCP link, after printing the
// banner, to the checked address.
func newSoftphoneTCP(cfg *pairing.TCPTransportConfig) (*pairing.TCPTransport, error) {
	addr, err := softphoneAddress()
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintln(softphoneBannerOut, softphoneBanner)
	cfg.Address = addr
	cfg.TCPEnabled = true
	return pairing.NewTCPTransport(cfg)
}

// softphoneTransport gives the TCP link the shape pairing and device sessions
// use: discovery reports the one software phone, and Connect dials it.
type softphoneTransport struct {
	*pairing.TCPTransport
	address string
	logger  *slog.Logger
}

var _ pairingTransport = (*softphoneTransport)(nil)

func (t *softphoneTransport) Scan(context.Context) ([]phone.ScanResult, error) {
	return []phone.ScanResult{{Address: t.address, LocalName: softphoneName}}, nil
}

func (t *softphoneTransport) ScanAll(ctx context.Context) ([]phone.ScanResult, error) {
	return t.Scan(ctx)
}

// Connect dials the software phone at XKEY_SOFTPHONE_ADDR whatever address
// the record holds: the link never leaves loopback, and the phone's identity
// is proved by the Noise keys, the fingerprint and the attestation, not by
// its address.
func (t *softphoneTransport) Connect(ctx context.Context, address string) error {
	if address != t.address {
		t.logger.Warn("software phone: record address differs; dialling "+softphoneAddrEnv,
			"record_address", address, "address", t.address)
	}
	return t.TCPTransport.Connect(ctx)
}

// openPhoneTransport is the software-phone build's link for pairing and
// device sessions.
func openPhoneTransport(cfg *phone.BLETransportConfig) (pairingTransport, error) {
	tcpCfg := &pairing.TCPTransportConfig{}
	logger := slog.Default()
	if cfg != nil {
		tcpCfg.ConnectTimeout = cfg.ConnectTimeout
		tcpCfg.OperationTimeout = cfg.OperationTimeout
		if cfg.Logger != nil {
			logger = cfg.Logger
		}
	}
	tcpCfg.Logger = logger
	tcp, err := newSoftphoneTCP(tcpCfg)
	if err != nil {
		return nil, err
	}
	return &softphoneTransport{TCPTransport: tcp, address: tcpCfg.Address, logger: logger}, nil
}

// openPhoneKeyBackend builds the phone key backend over a software-phone link
// that is opened -- address checked, banner printed, socket dialled -- by the
// backend's Connect: as with Bluetooth, a phone that cannot be reached fails at Connect, not at construction. The
// config, and with it cfg.OwnsStaticKey, goes to
// phone.NewPhoneKeyBackendWithTransport unchanged, so its rules alone decide
// who releases the key.
func openPhoneKeyBackend(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
	if cfg == nil {
		cfg = phone.DefaultPhoneKeyBackendConfig()
	}
	return phone.NewPhoneKeyBackendWithTransport(cfg, &softphoneBackendLink{cfg: pairing.TCPTransportConfig{
		ConnectTimeout:   cfg.ConnectTimeout,
		OperationTimeout: cfg.OperationTimeout,
		Logger:           cfg.Logger,
	}})
}

// softphoneBackendLink is the backend's link: a TCP transport that Connect
// dials. A send never dials: on a dropped socket the backend sees the send or
// receive error, so nothing of one session reaches the socket of the next.
type softphoneBackendLink struct {
	cfg    pairing.TCPTransportConfig
	mu     sync.Mutex
	tcp    *pairing.TCPTransport
	closed bool
}

var _ pairingproto.Transport = (*softphoneBackendLink)(nil)

// Connect dials the software phone. It keeps a socket that is up and replaces
// one that is dead. The phone backend calls it before every handshake.
func (l *softphoneBackendLink) Connect(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return pairingproto.ErrBackendClosed
	}
	if l.tcp != nil {
		if l.tcp.IsConnected() {
			return nil
		}
		dead := l.tcp
		l.tcp = nil
		if err := dead.Close(); err != nil {
			slog.Default().Debug("closing the dead software phone socket failed", "error", err)
		}
	}
	cfg := l.cfg
	tcp, err := newSoftphoneTCP(&cfg)
	if err != nil {
		return err
	}
	if err := tcp.Connect(ctx); err != nil {
		return errors.Join(err, tcp.Close())
	}
	l.tcp = tcp
	return nil
}

func (l *softphoneBackendLink) current() *pairing.TCPTransport {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tcp
}

func (l *softphoneBackendLink) Send(ctx context.Context, message []byte) error {
	tcp := l.current()
	if tcp == nil {
		return pairingproto.ErrNotConnected
	}
	return tcp.Send(ctx, message)
}

func (l *softphoneBackendLink) Receive(ctx context.Context) ([]byte, error) {
	tcp := l.current()
	if tcp == nil {
		return nil, pairingproto.ErrNotConnected
	}
	return tcp.Receive(ctx)
}

func (l *softphoneBackendLink) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	tcp := l.current()
	if tcp == nil {
		return nil, pairingproto.ErrNotConnected
	}
	return tcp.SendAndReceive(ctx, message)
}

func (l *softphoneBackendLink) IsConnected() bool {
	tcp := l.current()
	return tcp != nil && tcp.IsConnected()
}

// Disconnect drops the current socket and leaves the link open: the next
// Connect dials again. The phone backend calls it when a session is lost or
// a handshake failed, so a restarted softphone is reached on a fresh
// connection.
func (l *softphoneBackendLink) Disconnect() error {
	l.mu.Lock()
	tcp := l.tcp
	l.tcp = nil
	l.mu.Unlock()
	if tcp == nil {
		return nil
	}
	return tcp.Close()
}

func (l *softphoneBackendLink) Close() error {
	l.mu.Lock()
	l.closed = true
	tcp := l.tcp
	l.mu.Unlock()
	if tcp == nil {
		return nil
	}
	return tcp.Close()
}
