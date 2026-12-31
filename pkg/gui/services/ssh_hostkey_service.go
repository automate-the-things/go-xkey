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

	"github.com/automate-the-things/go-xkey/pkg/audit"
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
// tests. A removed pin is recorded with the audit logger, if one is set.
type SSHHostKeyService struct {
	ctx         context.Context
	embedded    sshclient.Client
	auditLogger audit.Logger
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

// SetAuditLogger sets the audit logger that records removed pins.
func (s *SSHHostKeyService) SetAuditLogger(l audit.Logger) { s.auditLogger = l }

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

// RemoveHostKey deletes the pin of host from the xkey store. host is a name as
// ListHostKeys returns it, without a port. A host without a pin gives the SDK's
// error unchanged.
//
// What the next connection to host does depends on the policies of
// SSHConnectService and SSHConsoleService:
//   - With the host key policy "ask" the user is asked for the key again, with
//     "accept-new" the key is accepted without a question, and with "yes" the
//     connection is refused.
//   - With the known hosts policy "system" or "both", a matching entry in
//     ~/.ssh/known_hosts is still trusted without a question, and "both" also
//     pins it in the xkey store again.
//   - The ssh client of the system terminal also trusts the known_hosts files
//     of the machine, such as /etc/ssh/ssh_known_hosts.
//
// A managed system terminal session that still runs can bring the pin back. It
// works on its own known_hosts file, with every pin of the store at its start
// and each key accepted since, and it pins the hosts of that file that have no
// pin every few seconds and once more at its end. The end of the terminal does
// not end the session: it runs until StopAll or for sshSessionTTL. A removal
// after that is not undone by the session.
func (s *SSHHostKeyService) RemoveHostKey(host string) error {
	start := time.Now()
	if s.embedded == nil {
		return ErrSSHUnavailable
	}
	if host == "" {
		return &SSHHostKeyMissingHostError{}
	}
	fingerprint := s.pinnedFingerprint(host)
	err := s.embedded.KnownHosts().Remove(s.bg(), sshclient.RemoveKnownHostRequest{
		Scope: sshConnectScope, Owner: sshConnectOwner, Host: host,
	})
	return auditSSHEntryChange(s.auditLogger, audit.OpKeyDeleted, sshAuditHostKeys, host, fingerprint, err, start)
}

// pinnedFingerprint returns the fingerprint that is pinned for host, for the
// audit entry of its removal. It is "" without an audit logger, and when the
// pin cannot be read: such a pin can still be removed.
func (s *SSHHostKeyService) pinnedFingerprint(host string) string {
	if s.auditLogger == nil {
		return ""
	}
	pins, err := s.ListHostKeys()
	if err != nil {
		return ""
	}
	for _, p := range pins {
		if p.Host == host {
			return p.Fingerprint
		}
	}
	return ""
}

// bg returns the service context, falling back to background before startup.
func (s *SSHHostKeyService) bg() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}
