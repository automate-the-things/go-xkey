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
	"strconv"
	"strings"
	"sync"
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

// The reasons of an SSHAuthorizedKeyInvalidError that the parser of the SDK does
// not give, or gives with a part of the line in them.
var (
	errSSHLineNotSingle = errors.New("the text has a line break or a NUL character inside, and only one key can be added at a time")
	errSSHLineKeyType   = errors.New("the key type in front of the key is not the type of the key")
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
// tests. Its methods are safe for concurrent use.
type SSHAuthorizedKeyService struct {
	mu          sync.RWMutex // protects the fields below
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
func (s *SSHAuthorizedKeyService) SetContext(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ctx = ctx
}

// SetEmbeddedClient sets/replaces the embedded SSH client.
func (s *SSHAuthorizedKeyService) SetEmbeddedClient(c sshclient.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.embedded = c
}

// SetAuditLogger sets the audit logger that records added and removed keys.
func (s *SSHAuthorizedKeyService) SetAuditLogger(l audit.Logger) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditLogger = l
}

// ListAuthorizedKeys returns the authorized keys, sorted by name. The list is
// empty, not nil, when there are none.
func (s *SSHAuthorizedKeyService) ListAuthorizedKeys() ([]*SSHAuthorizedKeyInfo, error) {
	ctx, embedded, _ := s.state()
	if embedded == nil {
		return nil, ErrSSHUnavailable
	}
	entries, err := embedded.AuthorizedKeys().List(ctx, sshclient.ListAuthorizedKeysRequest{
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

// AddAuthorizedKey stores line, one public key in the authorized_keys format,
// under name. One line break at the end of line is accepted. A line that is no
// public key, or that has more than one line, gives an
// *SSHAuthorizedKeyInvalidError and stores nothing. A name that is taken gives
// the SDK's error unchanged.
func (s *SSHAuthorizedKeyService) AddAuthorizedKey(name, line string) error {
	start := time.Now()
	ctx, embedded, auditLogger := s.state()
	if embedded == nil {
		return ErrSSHUnavailable
	}
	if name == "" {
		return ErrSSHMissingName
	}
	fingerprint, err := checkSSHLine(ctx, embedded, line)
	if err == nil {
		err = embedded.AuthorizedKeys().Add(ctx, sshclient.AddAuthorizedKeyRequest{
			Scope: sshDefaultScope, Owner: sshDefaultOwner, Name: name, Line: line,
		})
	}
	return auditSSHEntryChange(auditLogger, audit.OpKeyCreated, sshAuditAuthorizedKeys, name, line, fingerprint, err, start)
}

// RemoveAuthorizedKey deletes the authorized key that is stored under name. A
// name without an entry gives the SDK's error unchanged.
func (s *SSHAuthorizedKeyService) RemoveAuthorizedKey(name string) error {
	start := time.Now()
	ctx, embedded, auditLogger := s.state()
	if embedded == nil {
		return ErrSSHUnavailable
	}
	if name == "" {
		return ErrSSHMissingName
	}
	// The fingerprint is only for the audit entry: an entry that cannot be read
	// can still be removed.
	fingerprint := ""
	if auditLogger != nil {
		if e, gerr := embedded.AuthorizedKeys().Get(ctx, sshDefaultScope, sshDefaultOwner, name); gerr == nil {
			fingerprint = sshLineFingerprint(e.Line)
		}
	}
	err := embedded.AuthorizedKeys().Remove(ctx, sshDefaultScope, sshDefaultOwner, name)
	return auditSSHEntryChange(auditLogger, audit.OpKeyDeleted, sshAuditAuthorizedKeys, name, "", fingerprint, err, start)
}

// state returns the context, which is the background context before startup, the
// client and the audit logger. An operation reads them once, at its start, and
// does not hold the lock while it uses them.
func (s *SSHAuthorizedKeyService) state() (context.Context, sshclient.Client, audit.Logger) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ctx == nil {
		return context.Background(), s.embedded, s.auditLogger
	}
	return s.ctx, s.embedded, s.auditLogger
}

// checkSSHLine returns the fingerprint of the one public key in line. Emit
// reads line with the parser of Add and does not use the store.
func checkSSHLine(ctx context.Context, c sshclient.Client, line string) (string, error) {
	// The parser stops after the first key and reports nothing about the lines
	// that follow it.
	text := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if strings.ContainsAny(text, "\n\r\x00") {
		return "", &SSHAuthorizedKeyInvalidError{Err: errSSHLineNotSingle}
	}
	if _, err := c.AuthorizedKeys().Emit(ctx, sshclient.EmitRequest{PublicKey: line}); err != nil {
		// The parser quotes only one thing, the word of line that stands where
		// the key type belongs, and that word can be the key itself.
		if strings.Contains(err.Error(), `"`) {
			err = errSSHLineKeyType
		}
		return "", &SSHAuthorizedKeyInvalidError{Err: err}
	}
	return sshLineFingerprint(line), nil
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

// redactSSHKeys returns a replacer that puts a fingerprint in the place of each
// of texts that holds a public key, and of each of those keys where it stands
// alone. A text holds a key when it is a line in the authorized_keys format, or
// when one of its words is the base64 form of a key.
func redactSSHKeys(texts ...string) *strings.Replacer {
	type replacement struct{ text, fingerprint string }
	var whole []replacement
	var blobs []string
	for _, text := range texts {
		var fingerprint string
		if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text)); err == nil {
			fingerprint = ssh.FingerprintSHA256(key)
			blobs = append(blobs, base64.StdEncoding.EncodeToString(key.Marshal()), fingerprint)
		}
		for _, word := range strings.FieldsFunc(text, notBase64) {
			blob, err := base64.RawStdEncoding.DecodeString(word)
			if err != nil {
				continue
			}
			key, err := ssh.ParsePublicKey(blob)
			if err != nil {
				continue
			}
			fp := ssh.FingerprintSHA256(key)
			blobs = append(blobs, word+"==", fp, word+"=", fp, word, fp)
			if fingerprint == "" {
				fingerprint = fp
			}
		}
		if fingerprint != "" {
			// A store trims the line, and its errors can quote either form.
			for _, form := range []string{text, strings.TrimSpace(text)} {
				quoted := strconv.Quote(form)
				whole = append(whole,
					replacement{form, fingerprint},
					replacement{quoted[1 : len(quoted)-1], fingerprint})
			}
		}
	}
	// Of two strings that match at one place the replacer takes the first. The
	// longest goes first: one text can be the start of another, as a key line
	// without its comment is.
	slices.SortStableFunc(whole, func(a, b replacement) int { return cmp.Compare(len(b.text), len(a.text)) })
	pairs := make([]string, 0, 2*len(whole)+len(blobs))
	for _, r := range whole {
		pairs = append(pairs, r.text, r.fingerprint)
	}
	return strings.NewReplacer(append(pairs, blobs...)...)
}

// notBase64 reports whether r is no digit of the base64 alphabet.
func notBase64(r rune) bool {
	return (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '+' && r != '/'
}

// auditSSHEntryChange records that the entry name of an SSH store was added or
// removed, or that this failed with err. line is the key line that the caller
// gave for the entry, or "". It returns err, joined with the error of the audit
// logger if the change could not be recorded. A nil logger records nothing.
func auditSSHEntryChange(l audit.Logger, op audit.OperationType, backend, name, line, fingerprint string, err error, start time.Time) error {
	if l == nil {
		return err
	}
	reason := ""
	if err != nil {
		reason = err.Error()
	}
	// A key must not reach the audit log. It can be given as the name, and the
	// errors of the stores can repeat the name and the line.
	reason = redactSSHKeys(name, line).Replace(reason)
	name = redactSSHKeys(name).Replace(name)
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
