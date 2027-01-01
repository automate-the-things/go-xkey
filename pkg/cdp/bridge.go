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

package cdp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// StoredCredential holds the credential data needed to register a FIDO2
// credential with a CDP virtual authenticator. Callers map their own
// credential storage types to this struct before calling SyncCredentials.
//
// The binary fields (CredentialID, PrivateKey, UserHandle) are carried in the
// Chrome DevTools Protocol wire encoding: standard base64 (RFC 4648 section 4)
// with padding — NOT base64url. They are passed verbatim to and from the CDP
// WebAuthn.Credential JSON, so callers must encode/decode with the standard
// alphabet, not the URL-safe one.
type StoredCredential struct {
	// CredentialID is the standard-base64-encoded credential identifier.
	CredentialID string

	// IsResidentCredential indicates whether this is a discoverable credential.
	IsResidentCredential bool

	// RpID is the relying party identifier (e.g., "example.com").
	RpID string

	// privateKey holds the standard-base64-encoded PKCS#8 private key in
	// mlocked, guard-paged protected memory (go-xkms#587). It is
	// unexported so no consumer can hold the key material as an
	// unwipeable Go string; use SetPrivateKey to store it and
	// PrivateKey to export a copy at a serialization boundary. nil
	// means no private key is set. The persisted JSON form keeps the
	// historical "PrivateKey" key via MarshalJSON/UnmarshalJSON.
	privateKey *secure.Buffer

	// UserHandle is the standard-base64-encoded user handle (may be empty).
	UserHandle string

	// SignCount is the current signature counter value. It is 64 bits wide on
	// every platform, so that a number outside the 32 bits of a WebAuthn
	// counter arrives as it is and can be refused.
	SignCount int64
}

// SetPrivateKey copies the standard-base64-encoded PKCS#8 private key into
// protected memory, replacing (and destroying) any previous value. The value
// is stored verbatim. An empty key clears the stored value. key stays the
// caller's, who wipes it.
//
// Returns a wrapped ErrProtectedMemory if the protected allocation fails.
func (c *StoredCredential) SetPrivateKey(key []byte) error {
	if len(key) == 0 {
		c.privateKey.Destroy()
		c.privateKey = nil
		return nil
	}
	buf, err := secure.NewBufferFromBytes(bytes.Clone(key))
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrProtectedMemory, Cause: err}
	}
	c.privateKey.Destroy()
	c.privateKey = buf
	return nil
}

// HasPrivateKey reports whether the credential holds private key material.
func (c *StoredCredential) HasPrivateKey() bool {
	return c != nil && c.privateKey != nil
}

// PrivateKey returns a caller-owned copy of the standard-base64-encoded PKCS#8
// private key, or nil when no private key is set. The caller MUST wipe it
// (secure.Wipe) as soon as it has been used. Returns a wrapped
// ErrProtectedMemory if the protected buffer can no longer be read.
func (c *StoredCredential) PrivateKey() ([]byte, error) {
	if c == nil || c.privateKey == nil {
		return nil, nil
	}
	out, err := secure.CopyOut(c.privateKey)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrProtectedMemory, Cause: err}
	}
	return out, nil
}

// storedCredentialJSON is the persisted JSON form of StoredCredential. It
// exists so the protected in-memory private key round-trips through the
// historical wire format unchanged: the "PrivateKey" key carries the
// base64 string exactly as it did when PrivateKey was an exported string
// field.
type storedCredentialJSON struct {
	CredentialID         string           `json:"CredentialID"`
	IsResidentCredential bool             `json:"IsResidentCredential"`
	RpID                 string           `json:"RpID"`
	PrivateKey           xkms.SecretBytes `json:"PrivateKey"`
	UserHandle           string           `json:"UserHandle"`
	SignCount            int64            `json:"SignCount"`
}

// MarshalJSON implements json.Marshaler, exporting the protected private
// key into the historical "PrivateKey" JSON key. Serialization necessarily
// materializes the key on the heap; that residue belongs to the
// persistence boundary (the same string is about to be sent over the CDP
// wire), not to this type.
//
// The receiver is a value, not a pointer: StoredCredential's public API
// (CredentialSink, SyncCredentials) passes it by value throughout this
// package, and a pointer-receiver Marshaler is silently skipped by
// encoding/json for a non-addressable value held in an interface — it
// would fall back to the default struct encoding and drop the unexported
// privateKey field with no error. A value receiver is in the method set of
// both StoredCredential and *StoredCredential, so json.Marshal reaches it
// either way.
func (c StoredCredential) MarshalJSON() ([]byte, error) {
	privateKey, err := c.PrivateKey()
	if err != nil {
		return nil, err
	}
	defer secure.Wipe(privateKey)
	wire := storedCredentialJSON{
		CredentialID:         c.CredentialID,
		IsResidentCredential: c.IsResidentCredential,
		RpID:                 c.RpID,
		PrivateKey:           privateKey,
		UserHandle:           c.UserHandle,
		SignCount:            c.SignCount,
	}
	return json.Marshal(wire)
}

// UnmarshalJSON implements json.Unmarshaler, adopting the "PrivateKey"
// JSON key into protected memory.
func (c *StoredCredential) UnmarshalJSON(data []byte) error {
	var aux storedCredentialJSON
	defer aux.PrivateKey.Wipe()
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	c.CredentialID = aux.CredentialID
	c.IsResidentCredential = aux.IsResidentCredential
	c.RpID = aux.RpID
	c.UserHandle = aux.UserHandle
	c.SignCount = aux.SignCount
	return c.SetPrivateKey(aux.PrivateKey)
}

// CredentialSink persists a credential captured from the Chrome virtual
// authenticator into xkey's storage backend. It is invoked from the CDP read
// loop the instant Chrome reports a new credential (WebAuthn.credentialAdded),
// guaranteeing the private key is durable before the process can be killed, and
// again after each sign-in (WebAuthn.credentialAsserted) with the advanced
// signature counter. The same credential can therefore arrive many times.
// Implementations must be safe for concurrent invocation and must not block.
// The bridge owns the private key of cred and releases it when the sink
// returns.
type CredentialSink func(cred StoredCredential) error

// Bridge syncs xkey FIDO2 credentials to a Chrome DevTools virtual authenticator
// and captures credentials created inside that authenticator back into xkey
// storage. It manages the lifecycle of a single virtual authenticator instance.
type Bridge struct {
	client  *Client
	logger  *slog.Logger
	started atomic.Bool
	sink    CredentialSink

	// authenticatorID holds the ID as a string. It is atomic because
	// AuthenticatorID reads it without opMu, which a running operation can hold
	// for long.
	authenticatorID atomic.Value

	// opMu is held shared by an operation that calls Chrome for a started
	// bridge, and exclusively by Start and by the teardown in Close.
	opMu sync.RWMutex

	// lifeMu guards life, which ends the calls of the operations under way,
	// and endLife, by which Close ends it. Close replaces both once those
	// operations are over, so that the bridge can be started again.
	lifeMu  sync.Mutex
	life    context.Context
	endLife context.CancelFunc
}

// NewBridge creates a Bridge that will use the provided CDP client to manage
// a virtual authenticator. The client must already be connected. The optional
// sink, when non-nil, is called to persist credentials created inside the
// Chrome virtual authenticator during the session.
func NewBridge(client *Client, logger *slog.Logger) *Bridge {
	b := &Bridge{
		client: client,
		logger: logger,
	}
	b.life, b.endLife = context.WithCancel(context.Background())
	return b
}

// operationContext derives the context of one operation, which ends with ctx
// and when the bridge closes. The caller holds opMu and calls the returned
// function when the operation is over.
func (b *Bridge) operationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	b.lifeMu.Lock()
	life := b.life
	b.lifeMu.Unlock()

	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(life, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

// SetCredentialSink registers the persistence callback used to durably capture
// credentials created inside the Chrome virtual authenticator. It must be set
// before Start so the credentialAdded subscription is active for the whole
// session.
func (b *Bridge) SetCredentialSink(sink CredentialSink) {
	b.sink = sink
}

// The CDP events the bridge captures. Both carry the whole credential: the
// first when it is registered, the second after each sign-in, with the
// advanced signature counter.
const (
	eventCredentialAdded    = "WebAuthn.credentialAdded"
	eventCredentialAsserted = "WebAuthn.credentialAsserted"
)

// credentialAddedEvent is the params payload of the credentialAdded and
// credentialAsserted CDP events.
type credentialAddedEvent struct {
	AuthenticatorID string     `json:"authenticatorId"`
	Credential      Credential `json:"credential"`
}

// handleEvent dispatches CDP events relevant to credential capture.
func (b *Bridge) handleEvent(method string, params json.RawMessage) {
	if method != eventCredentialAdded && method != eventCredentialAsserted {
		return
	}

	var ev credentialAddedEvent
	defer ev.Credential.Wipe()
	if err := json.Unmarshal(params, &ev); err != nil {
		b.logger.Warn("CDP credential event parse failed",
			slog.String("event", method),
			slog.String("error", err.Error()))
		return
	}

	b.persistCaptured(ev.Credential)
}

// persistCaptured maps a CDP credential to a StoredCredential and forwards it
// to the configured sink. Failures are logged; capture is best-effort but the
// private key has already been observed so the loss window is the sink itself.
func (b *Bridge) persistCaptured(cred Credential) {
	if b.sink == nil {
		return
	}

	if cred.CredentialID == "" || len(cred.PrivateKey) == 0 {
		b.logger.Warn("CDP captured credential missing id or key; skipping",
			slog.String("rpId", cred.RpID))
		return
	}

	// Mapped field by field rather than converted. This is the boundary
	// where a captured credential becomes a PERSISTED one, so what crosses
	// it should be an explicit decision: a struct conversion would silently
	// carry across any field later added to Credential.
	sc := StoredCredential{
		CredentialID:         cred.CredentialID,
		IsResidentCredential: cred.IsResidentCredential,
		RpID:                 cred.RpID,
		UserHandle:           cred.UserHandle,
		SignCount:            cred.SignCount,
	}
	if err := sc.SetPrivateKey(cred.PrivateKey); err != nil {
		b.logger.Warn("CDP credential capture protect failed",
			slog.String("credentialId", cred.CredentialID),
			slog.String("rpId", cred.RpID),
			slog.String("error", err.Error()))
		return
	}
	// The sink keeps its own copy of the key. An empty key only destroys the
	// protected one, which cannot fail.
	defer func() { _ = sc.SetPrivateKey(nil) }()

	if err := b.sink(sc); err != nil {
		b.logger.Error("CDP credential capture persist failed",
			slog.String("credentialId", cred.CredentialID),
			slog.String("rpId", cred.RpID),
			slog.String("error", err.Error()))
		return
	}

	b.logger.Info("CDP credential captured and persisted",
		slog.String("credentialId", cred.CredentialID),
		slog.String("rpId", cred.RpID))
}

// Start enables the WebAuthn domain and creates a virtual authenticator
// configured for CTAP2/USB with resident keys, user verification, and
// automatic presence simulation. Each call to Chrome is limited in time, and
// Close ends the one under way.
func (b *Bridge) Start(ctx context.Context) error {
	if b.client == nil {
		return ErrBridgeNilClient
	}

	b.opMu.Lock()
	defer b.opMu.Unlock()

	if b.started.Load() {
		return ErrBridgeAlreadyStarted
	}

	ctx, cancel := b.operationContext(ctx)
	defer cancel()

	// Register the event handler before enabling WebAuthn so credentialAdded
	// events are captured for the entire session.
	if b.sink != nil {
		b.client.OnEvent(b.handleEvent)
	}

	if err := b.client.Enable(ctx); err != nil {
		return err
	}

	opts := &AuthenticatorOptions{
		Protocol:                    "ctap2",
		Transport:                   "usb",
		HasResidentKey:              true,
		HasUserVerification:         true,
		IsUserVerified:              true,
		AutomaticPresenceSimulation: true,
	}

	authID, err := b.client.AddVirtualAuthenticator(ctx, opts)
	if err != nil {
		// Best-effort disable on failure: the caller only learns about the
		// AddVirtualAuthenticator failure (returned below), but a failed
		// disable would otherwise leave WebAuthn enabled with no
		// authenticator, silently, so it is at least logged. It runs even
		// when ctx is what ended the call; the client limits its time.
		if disableErr := b.client.Disable(context.WithoutCancel(ctx)); disableErr != nil {
			b.logger.Warn("CDP bridge: failed to disable WebAuthn after AddVirtualAuthenticator failure",
				slog.String("error", disableErr.Error()))
		}
		return err
	}

	b.authenticatorID.Store(authID)
	b.started.Store(true)

	b.logger.Info("CDP bridge started",
		slog.String("authenticatorId", authID))

	return nil
}

// SyncCredentials bulk-loads the given credentials into the virtual
// authenticator. Each credential is added independently; failures are
// collected and returned as a single wrapped error. When Chrome does not
// answer, the connection is lost or the bridge closes, the credentials that
// remain are not tried and count as failed.
func (b *Bridge) SyncCredentials(ctx context.Context, credentials []StoredCredential) error {
	b.opMu.RLock()
	defer b.opMu.RUnlock()

	if !b.started.Load() {
		return ErrBridgeNotStarted
	}

	ctx, cancel := b.operationContext(ctx)
	defer cancel()

	var firstErr error
	var failCount int

	for i := range credentials {
		privateKey, keyErr := credentials[i].PrivateKey()
		if keyErr != nil {
			failCount++
			if firstErr == nil {
				firstErr = keyErr
			}
			b.logger.Warn("failed to read credential key for sync",
				slog.String("credentialId", credentials[i].CredentialID),
				slog.String("error", keyErr.Error()))
			continue
		}
		cred := &Credential{
			CredentialID:         credentials[i].CredentialID,
			IsResidentCredential: credentials[i].IsResidentCredential,
			RpID:                 credentials[i].RpID,
			PrivateKey:           privateKey,
			UserHandle:           credentials[i].UserHandle,
			SignCount:            credentials[i].SignCount,
		}

		addErr := b.client.AddCredential(ctx, b.AuthenticatorID(), cred)
		secure.Wipe(privateKey)
		if err := addErr; err != nil {
			failCount++
			if firstErr == nil {
				firstErr = err
			}
			b.logger.Warn("failed to sync credential",
				slog.String("credentialId", credentials[i].CredentialID),
				slog.String("error", err.Error()))
			if chromeUnreachable(err) {
				failCount += len(credentials) - i - 1
				break
			}
		}
	}

	if firstErr != nil {
		return &SentinelCauseError{Sentinel: ErrCDPCredentialFailed,
			Cause: &WrappedError{Msg: fmt.Sprintf("%d of %d credentials failed", failCount, len(credentials)), Err: firstErr}}
	}

	b.logger.Info("credentials synced",
		slog.Int("count", len(credentials)),
		slog.String("authenticatorId", b.AuthenticatorID()))

	return nil
}

// chromeUnreachable reports whether err means that further calls on the same
// connection would fail or time out as well.
func chromeUnreachable(err error) bool {
	return errors.Is(err, ErrCDPRequestTimeout) ||
		errors.Is(err, ErrCDPWriteFailed) ||
		errors.Is(err, ErrCDPConnectionFailed)
}

// AuthenticatorID returns the CDP authenticator identifier, or an empty
// string if the bridge is not started. It does not wait for an operation or for
// Close.
func (b *Bridge) AuthenticatorID() string {
	id, _ := b.authenticatorID.Load().(string) // Nothing is stored before the first Start.
	return id
}

// CaptureAll performs a one-shot sweep of every credential currently held by
// the Chrome virtual authenticator and forwards each to the configured sink.
// It complements (but never replaces) event-driven capture: it guards against
// the unlikely loss of a credential event. Persistence on the event path
// is what protects against process kill — this sweep only runs at shutdown.
func (b *Bridge) CaptureAll(ctx context.Context) error {
	b.opMu.RLock()
	defer b.opMu.RUnlock()

	if !b.started.Load() {
		return ErrBridgeNotStarted
	}

	ctx, cancel := b.operationContext(ctx)
	defer cancel()
	if b.sink == nil {
		return nil
	}

	creds, err := b.client.GetCredentials(ctx, b.AuthenticatorID())
	if err != nil {
		return err
	}
	return b.saveSwept(ctx, creds, b.AuthenticatorID())
}

// saveSwept forwards the credentials of a sweep to the sink and wipes them.
// When ctx ends, it starts to save no more of them and returns an error.
func (b *Bridge) saveSwept(ctx context.Context, creds []Credential, authenticatorID string) error {
	defer func() {
		for i := range creds {
			creds[i].Wipe()
		}
	}()

	for i := range creds {
		if err := ctx.Err(); err != nil {
			return &WrappedError{Msg: fmt.Sprintf("%d of %d swept credentials not saved", len(creds)-i, len(creds)), Err: err}
		}
		b.persistCaptured(creds[i])
		creds[i].Wipe()
	}

	b.logger.Info("CDP shutdown credential sweep complete",
		slog.Int("count", len(creds)),
		slog.String("authenticatorId", authenticatorID))

	return nil
}

// sweep asks Chrome for its credentials until askUntil and saves them in the
// background until ctx ends. The returned channel closes when the last one is
// saved; it is nil when there is nothing to save.
func (b *Bridge) sweep(ctx context.Context, askUntil time.Time) <-chan struct{} {
	askCtx, cancel := context.WithDeadline(ctx, askUntil)
	defer cancel()

	creds, err := b.client.GetCredentials(askCtx, b.AuthenticatorID())
	if err != nil {
		b.logger.Warn("CDP shutdown credential sweep failed", slog.String("error", err.Error()))
		return nil
	}

	authenticatorID := b.AuthenticatorID()
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		if err := b.saveSwept(ctx, creds, authenticatorID); err != nil {
			b.logger.Warn("CDP shutdown credential sweep failed", slog.String("error", err.Error()))
		}
	}()
	return saved
}

// awaitSaves waits for the credentials on their way to the sink, so that the
// caller of Close can close the store behind it. A nil channel stands for
// nothing to wait for. When ctx ends the wait, it is logged.
func (b *Bridge) awaitSaves(ctx context.Context, saves ...<-chan struct{}) {
	for _, saved := range saves {
		if saved == nil {
			continue
		}
		select {
		case <-saved:
			continue // Also when ctx has ended.
		default:
		}
		select {
		case <-saved:
		case <-ctx.Done():
			b.logger.Error("CDP bridge closes while a captured credential is still being saved")
			return
		}
	}
}

// lockOperations takes opMu exclusively and reports whether it did so before
// ctx ended. Otherwise the bridge counts as closed as soon as the operations
// that hold opMu are over.
func (b *Bridge) lockOperations(ctx context.Context) bool {
	locked := make(chan struct{})
	go func() {
		b.opMu.Lock()
		close(locked)
	}()

	select {
	case <-locked:
		return true
	case <-ctx.Done():
	}

	go func() {
		<-locked
		defer b.opMu.Unlock()
		b.renewLife()
		b.started.Store(false)
		b.authenticatorID.Store("")
	}()
	return false
}

// renewLife lets operations run again after Close ended the earlier ones. The
// caller holds opMu exclusively.
func (b *Bridge) renewLife() {
	b.lifeMu.Lock()
	defer b.lifeMu.Unlock()
	b.life, b.endLife = context.WithCancel(context.Background())
}

// dropConnection closes the connection of the client. Chrome removes the
// virtual authenticator with the session it belongs to.
func (b *Bridge) dropConnection(ctx context.Context) {
	deadline, _ := ctx.Deadline()
	if err := b.client.disconnect(deadline); err != nil {
		b.logger.Warn("CDP bridge: closing the connection failed", slog.String("error", err.Error()))
	}
}

// Close removes the virtual authenticator and disables the WebAuthn domain.
// It is safe to call Close on a bridge that was never started. The calls under
// way in other goroutines end first, with an error, and a credential that is
// being saved reaches the sink before Close returns. All of that together takes
// no longer than the limit of one call; a sink that needs more is logged and
// left to finish on its own.
//
// When an operation is not over by then, or the teardown fails, Close ends the
// connection of the client, because Chrome removes the virtual authenticator
// with its session. The bridge and the client cannot be used again after that.
func (b *Bridge) Close() error {
	if b.client == nil {
		return nil // Start refuses to run without a client.
	}

	limit := b.client.limit()
	end := time.Now().Add(limit)
	ctx, cancel := context.WithDeadline(context.Background(), end)
	defer cancel()

	b.lifeMu.Lock()
	b.endLife()
	b.lifeMu.Unlock()

	if !b.lockOperations(ctx) {
		b.logger.Warn("CDP bridge: an operation did not end in time; closing the connection")
		b.dropConnection(ctx)
		b.awaitSaves(ctx, b.client.detachHandler())
		return &SentinelCauseError{Sentinel: ErrCDPRequestTimeout, Cause: ctx.Err()}
	}
	defer b.opMu.Unlock()
	b.renewLife()

	if !b.started.Load() {
		return nil
	}

	var firstErr error

	// Complementary shutdown sweep: persist anything the event path may have
	// missed before the authenticator is torn down. The primary durability
	// guarantee is the credential event handler, not this sweep.
	// Chrome has half of the time to answer it, so that a Chrome that does not
	// still gets the calls of the teardown.
	var swept <-chan struct{}
	if b.sink != nil {
		swept = b.sweep(ctx, end.Add(-limit/2))
	}

	// The removal leaves the last quarter of the time to Disable.
	removeCtx, endRemove := context.WithDeadline(ctx, end.Add(-limit/4))
	err := b.client.RemoveVirtualAuthenticator(removeCtx, b.AuthenticatorID())
	endRemove()
	if err != nil {
		firstErr = err
		b.logger.Warn("failed to remove virtual authenticator",
			slog.String("authenticatorId", b.AuthenticatorID()),
			slog.String("error", err.Error()))
	}

	if err := b.client.Disable(ctx); err != nil {
		b.logger.Warn("failed to disable WebAuthn", slog.String("error", err.Error()))
		if firstErr == nil {
			firstErr = err
		}
	}

	if firstErr != nil {
		b.dropConnection(ctx)
	}

	// The handler stays until here: Chrome can report a credential until the
	// authenticator is gone. A reused client delivers no more events to us.
	b.awaitSaves(ctx, swept, b.client.detachHandler())

	b.started.Store(false)
	b.authenticatorID.Store("")

	b.logger.Info("CDP bridge closed")

	return firstErr
}
