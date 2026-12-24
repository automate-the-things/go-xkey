// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package services

import (
	"cmp"
	"context"
	"slices"
	"time"

	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// SSHHostKeyInfo is the frontend-facing view of a pinned SSH host key.
type SSHHostKeyInfo struct {
	// Host is the host the key is pinned for, without a port.
	Host        string `json:"host"`
	Fingerprint string `json:"fingerprint"`
	Algorithm   string `json:"algorithm"`
	Source      string `json:"source"`
	AddedAt     string `json:"added_at"` // RFC 3339
}

// SSHHostKeyService lists and removes the SSH host keys the app has pinned:
// the ones SSHConnectService and SSHConsoleService record when the user
// accepts a host key. Those pins are always in the local store, so the service
// has no server mode.
//
// The service is not bound to the window yet: it has no caller outside its
// tests, and it writes no audit entry.
type SSHHostKeyService struct {
	ctx      context.Context
	embedded sshclient.Client
}

// NewSSHHostKeyService constructs an SSHHostKeyService backed by the embedded
// SSH client. embedded may be nil, in which case operations return
// ErrSSHUnavailable until SetEmbeddedClient is called.
func NewSSHHostKeyService(embedded sshclient.Client) *SSHHostKeyService {
	return &SSHHostKeyService{embedded: embedded}
}

// SetContext is invoked by the Wails startup lifecycle hook.
func (s *SSHHostKeyService) SetContext(ctx context.Context) { s.ctx = ctx }

// SetEmbeddedClient sets/replaces the embedded SSH client.
func (s *SSHHostKeyService) SetEmbeddedClient(c sshclient.Client) { s.embedded = c }

// ListHostKeys returns the host keys the app has pinned, sorted by host. The
// list is empty, not nil, when there are none.
func (s *SSHHostKeyService) ListHostKeys() ([]*SSHHostKeyInfo, error) {
	if s.embedded == nil {
		return nil, ErrSSHUnavailable
	}
	pins, err := s.embedded.KnownHosts().List(s.bg(), sshclient.ListKnownHostsRequest{
		Scope: sshConnectScope, Owner: sshConnectOwner,
	})
	if err != nil {
		return nil, err
	}
	out := make([]*SSHHostKeyInfo, 0, len(pins))
	for _, p := range pins {
		out = append(out, &SSHHostKeyInfo{
			Host:        p.Host,
			Fingerprint: p.Fingerprint,
			Algorithm:   p.Algorithm,
			Source:      p.Source,
			AddedAt:     p.AddedAt.Format(time.RFC3339),
		})
	}
	slices.SortFunc(out, func(a, b *SSHHostKeyInfo) int { return cmp.Compare(a.Host, b.Host) })
	return out, nil
}

// RemoveHostKey removes the pin of host, so the next connection to it asks
// for its key again. host is a name as ListHostKeys returns it, without a
// port. A host without a pin gives the SDK's error unchanged.
func (s *SSHHostKeyService) RemoveHostKey(host string) error {
	if s.embedded == nil {
		return ErrSSHUnavailable
	}
	if host == "" {
		return &SSHHostKeyMissingHostError{}
	}
	return s.embedded.KnownHosts().Remove(s.bg(), sshclient.RemoveKnownHostRequest{
		Scope: sshConnectScope, Owner: sshConnectOwner, Host: host,
	})
}

// bg returns the service context, falling back to background before startup.
func (s *SSHHostKeyService) bg() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}
