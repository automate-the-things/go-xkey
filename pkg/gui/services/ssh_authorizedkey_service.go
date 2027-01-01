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
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	sshclient "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
	"golang.org/x/crypto/ssh"

	"github.com/automate-the-things/go-xkey/pkg/audit"
)

// The Backend values that tell the audit entries of the two SSH stores apart
// from those of the keys themselves, which have the same operation types.
const (
	sshAuditAuthorizedKeys = "ssh-authorized-keys"
	sshAuditHostKeys       = "ssh-host-keys"
)

// SSHAuthorizedKeyInfo is the frontend-facing view of an authorized SSH key.
type SSHAuthorizedKeyInfo struct {
	// Name is the name the entry is stored under.
	Name string `json:"name"`
	// Line is the entry in the authorized_keys format.
	Line string `json:"line"`
	// Fingerprint and Algorithm are empty when Line cannot be read.
	Fingerprint string   `json:"fingerprint"`
	Algorithm   string   `json:"algorithm"`
	Options     []string `json:"options,omitempty"`
	Comment     string   `json:"comment,omitempty"`
}

// SSHAuthorizedKeyService lists, adds and removes the authorized SSH keys in
// the local store. It works on the entries of the scope and owner that
// SSHService uses for keys; the command line reaches those with --owner local.
//
// The service is not bound to the window yet: it has no caller outside its
// tests.
type SSHAuthorizedKeyService struct {
	ctx         context.Context
	embedded    sshclient.Client
	auditLogger audit.Logger
}

// NewSSHAuthorizedKeyService constructs an SSHAuthorizedKeyService backed by
// the embedded SSH client. embedded may be nil, in which case operations return
// ErrSSHUnavailable until SetEmbeddedClient is called.
func NewSSHAuthorizedKeyService(embedded sshclient.Client) *SSHAuthorizedKeyService {
	return &SSHAuthorizedKeyService{embedded: embedded}
}

// SetContext is invoked by the Wails startup lifecycle hook.
func (s *SSHAuthorizedKeyService) SetContext(ctx context.Context) { s.ctx = ctx }

// SetEmbeddedClient sets/replaces the embedded SSH client.
func (s *SSHAuthorizedKeyService) SetEmbeddedClient(c sshclient.Client) { s.embedded = c }

// SetAuditLogger sets the audit logger that records added and removed keys.
func (s *SSHAuthorizedKeyService) SetAuditLogger(l audit.Logger) { s.auditLogger = l }

// ListAuthorizedKeys returns the authorized keys, sorted by name. The list is
// empty, not nil, when there are none.
func (s *SSHAuthorizedKeyService) ListAuthorizedKeys() ([]*SSHAuthorizedKeyInfo, error) {
	if s.embedded == nil {
		return nil, ErrSSHUnavailable
	}
	entries, err := s.embedded.AuthorizedKeys().List(s.bg(), sshclient.ListAuthorizedKeysRequest{
		Scope: sshDefaultScope, Owner: sshDefaultOwner,
	})
	if err != nil {
		return nil, err
	}
	out := make([]*SSHAuthorizedKeyInfo, 0, len(entries))
	for _, e := range entries {
		info := &SSHAuthorizedKeyInfo{Name: e.Name, Line: e.Line, Options: e.Options, Comment: e.Comment}
		if key, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(e.Line)); perr == nil {
			info.Fingerprint = ssh.FingerprintSHA256(key)
			info.Algorithm = key.Type()
		}
		out = append(out, info)
	}
	slices.SortFunc(out, func(a, b *SSHAuthorizedKeyInfo) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// AddAuthorizedKey stores line, a public key in the authorized_keys format,
// under name. A line that is no public key gives an
// *SSHAuthorizedKeyInvalidError. A name that is taken gives the SDK's error
// unchanged.
func (s *SSHAuthorizedKeyService) AddAuthorizedKey(name, line string) error {
	start := time.Now()
	if s.embedded == nil {
		return ErrSSHUnavailable
	}
	if name == "" {
		return ErrSSHMissingName
	}
	fingerprint, err := s.checkLine(line)
	if err == nil {
		err = s.embedded.AuthorizedKeys().Add(s.bg(), sshclient.AddAuthorizedKeyRequest{
			Scope: sshDefaultScope, Owner: sshDefaultOwner, Name: name, Line: line,
		})
	}
	return auditSSHEntryChange(s.auditLogger, audit.OpKeyCreated, sshAuditAuthorizedKeys, name, fingerprint, err, start)
}

// RemoveAuthorizedKey deletes the authorized key that is stored under name. A
// name without an entry gives the SDK's error unchanged.
func (s *SSHAuthorizedKeyService) RemoveAuthorizedKey(name string) error {
	start := time.Now()
	if s.embedded == nil {
		return ErrSSHUnavailable
	}
	if name == "" {
		return ErrSSHMissingName
	}
	// The fingerprint is only for the audit entry: an entry that cannot be read
	// can still be removed.
	fingerprint := ""
	if s.auditLogger != nil {
		if e, gerr := s.embedded.AuthorizedKeys().Get(s.bg(), sshDefaultScope, sshDefaultOwner, name); gerr == nil {
			fingerprint = sshLineFingerprint(e.Line)
		}
	}
	err := s.embedded.AuthorizedKeys().Remove(s.bg(), sshDefaultScope, sshDefaultOwner, name)
	return auditSSHEntryChange(s.auditLogger, audit.OpKeyDeleted, sshAuditAuthorizedKeys, name, fingerprint, err, start)
}

// checkLine returns the fingerprint of the public key in line. Emit reads line
// with the parser of Add and does not use the store.
func (s *SSHAuthorizedKeyService) checkLine(line string) (string, error) {
	if _, err := s.embedded.AuthorizedKeys().Emit(s.bg(), sshclient.EmitRequest{PublicKey: line}); err != nil {
		return "", &SSHAuthorizedKeyInvalidError{Err: err}
	}
	return sshLineFingerprint(line), nil
}

// bg returns the service context, falling back to background before startup.
func (s *SSHAuthorizedKeyService) bg() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

// sshLineFingerprint returns the fingerprint of the public key in line, a line
// in the authorized_keys format, or "" when line holds none.
func sshLineFingerprint(line string) string {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(key)
}

// auditSSHEntryChange records that the entry name of an SSH store was added or
// removed, or that this failed with err. It returns err, joined with the error
// of the audit logger if the change could not be recorded. A nil logger records
// nothing.
func auditSSHEntryChange(l audit.Logger, op audit.OperationType, backend, name, fingerprint string, err error, start time.Time) error {
	if l == nil {
		return err
	}
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	// A key line that was given as the name must not reach the audit log, and
	// the errors of the stores repeat the name.
	if key, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(name)); perr == nil {
		fp := ssh.FingerprintSHA256(key)
		blob := base64.StdEncoding.EncodeToString(key.Marshal())
		reason = strings.ReplaceAll(strings.ReplaceAll(reason, name, fp), blob, fp)
		name = fp
	}
	entry := audit.Entry{
		Timestamp:  time.Now(),
		Operation:  op,
		Backend:    backend,
		KeyID:      name,
		Success:    err == nil,
		Error:      reason,
		DurationMs: time.Since(start).Milliseconds(),
	}
	if fingerprint != "" {
		entry.Details = map[string]any{"fingerprint": fingerprint}
	}
	if auditErr := l.Log(entry); auditErr != nil {
		return errors.Join(err, auditErr)
	}
	return err
}
