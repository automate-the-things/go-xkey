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

// Package phone provides a FIDO2 key backend that communicates with
// Android phones via Bluetooth Low Energy (BLE) for hardware-backed
// key storage and cryptographic operations.
//
// The phone backend uses the Noise protocol (XX pattern) for secure
// communication and supports biometric verification on the phone
// before signing operations.
//
// Build with the "ble" tag to enable BLE support:
//
//	go build -tags ble
package phone

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/automate-the-things/go-xkey/internal/lifecycle"
	"github.com/automate-the-things/go-xkey/pkg/attestation"
	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/notify"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/fido2/keybackend"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/jeremyhahn/go-xkms/sdk/go/userverify"
)

// Backend type constant.
const (
	BackendTypePhone xkms.BackendType = xkms.BackendTypePhone
)

// VerifyUserAuthenticatorName is the RP name VerifyUser sends when the
// token it gates is not scoped to a relying party: the user is then
// verifying to the authenticator itself (ruling 180).
const VerifyUserAuthenticatorName = "xkey"

// verifyUserTimeout bounds one VerifyUser exchange. The authenticator holds
// its command lock across the exchange, so a phone that never answers would
// otherwise block every later CTAP command. It is the challenge's own
// lifetime, userverify.ChallengeLifetime: an answer arriving later is refused
// as expired anyway.
//
// A var rather than a const so tests can exercise the timeout branch without
// spending the production window on it. Nothing else writes it.
var verifyUserTimeout = userverify.ChallengeLifetime

// BLE configuration constants.
const (
	// XKeyServiceUUIDString is the string representation of the xKey BLE service UUID.
	XKeyServiceUUIDString = "f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d0f1d0"

	// ControlPointUUIDString is the string representation of the control point characteristic UUID.
	ControlPointUUIDString = "f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d00001"

	// ResponseUUIDString is the string representation of the response characteristic UUID.
	ResponseUUIDString = "f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d00002"

	// StatusUUIDString is the string representation of the status characteristic UUID.
	StatusUUIDString = "f1d0f1d0-f1d0-f1d0-f1d0-f1d0f1d00003"

	// DefaultMTU is the default Maximum Transmission Unit for BLE GATT.
	DefaultMTU = 247

	// ScanTimeout is the default timeout for device scanning.
	ScanTimeout = 30 * time.Second

	// ConnectTimeout is the default timeout for connection establishment.
	ConnectTimeout = 10 * time.Second

	// OperationTimeout is the default timeout for operations (includes biometric wait).
	OperationTimeout = 60 * time.Second
)

// PhoneKeyBackendConfig configures the phone key backend.
type PhoneKeyBackendConfig struct {
	// DeviceAddress is the BLE address of the phone to connect to.
	// If empty, will scan for xKey devices.
	DeviceAddress string

	// LocalStaticKey is the persistent local Noise static key, held in
	// protected memory. If nil, the constructor generates one and sets
	// OwnsStaticKey, so the backend always holds a key it can release.
	LocalStaticKey *bootstrap.NoiseStaticKey

	// OwnsStaticKey transfers ownership of LocalStaticKey to the backend, so
	// that Close destroys it. Set it when the key has no other owner — a
	// helper that builds a backend and hands it to a caller has nowhere else
	// to keep the key, and the protected pages would otherwise stay resident
	// for the life of the process. Leave it false when the caller keeps the
	// key: destroying a borrowed key frees pages another session may still be
	// reading.
	OwnsStaticKey bool

	// ExpectedRemoteStatic is the expected phone's static public key.
	// If set, connection will fail if the phone's key doesn't match.
	ExpectedRemoteStatic []byte

	// TrustNewDevices allows connecting to devices without a stored expected key.
	// When false (default), connections to unknown devices are rejected.
	// When true, any device can connect (for initial pairing).
	TrustNewDevices bool

	// ExpectedDeviceFingerprint is the expected Android device's attestation fingerprint.
	// This is used in the pre-handshake identity exchange to compute the prologue.
	// If set, the connection will fail if the phone returns a different fingerprint.
	// Should be the SHA-256 of the device's attestation root certificate.
	ExpectedDeviceFingerprint []byte

	// ScanTimeout is the timeout for scanning for devices.
	ScanTimeout time.Duration

	// ConnectTimeout is the timeout for establishing connection.
	ConnectTimeout time.Duration

	// OperationTimeout is the timeout for individual operations.
	OperationTimeout time.Duration

	// MTU is the preferred BLE MTU.
	MTU int

	// Logger is the structured logger.
	Logger *slog.Logger

	// Notifier receives desktop notifications when biometric approval is pending.
	// If nil, no desktop notifications are shown.
	Notifier notify.Notifier

	// AuditLogger for security audit logging. If nil, no audit logging occurs.
	AuditLogger audit.Logger

	// DeviceName is the human-readable name of the phone. Audit events carry
	// it, and a connect with a pairing record tries the phones that advertise
	// it before the others.
	DeviceName string

	// RequireLiveAttestation makes the #129 challenge-response proof mandatory
	// on this connection: after the Noise handshake, the peer must present its
	// attestation chain and sign a fresh challenge with the attested key, or
	// the connection is refused.
	//
	// Set it from the pairing record's attestation protocol version. It is a
	// separate field from LiveAttest, rather than "enforce if a verifier is
	// set", so that FORGETTING to wire the verifier is a refusal instead of a
	// silently skipped check. A security control that fails open on a caller's
	// omission is one omission away from being absent — the same defect
	// PerformHandshake's identity-exchange switch was fixed for.
	RequireLiveAttestation bool

	// LiveAttest performs the challenge-response exchange and judges the
	// answer. It is injected because the decision needs trust material and a
	// pairing record, neither of which this package knows about: pkg/phone
	// carries the transport and the session, not policy.
	//
	// exchange runs one encrypted JSON-RPC round trip over the session just
	// established; channelBinding is that session's attestation channel
	// binding.
	LiveAttest pairingproto.LiveAttestFunc

	// VerifyUser runs the local.verifyUser exchange behind the backend's
	// VerifyUser method (ruling 167): the phone signs a fresh challenge with
	// its user-verification key, which only a biometric match unlocks, and
	// the function judges the answer. It is injected for the same reason as
	// LiveAttest. Nil refuses every VerifyUser with
	// ErrUserVerifierUnavailable.
	VerifyUser pairingproto.VerifyUserFunc
}

// DefaultPhoneKeyBackendConfig returns default configuration.
func DefaultPhoneKeyBackendConfig() *PhoneKeyBackendConfig {
	return &PhoneKeyBackendConfig{
		ScanTimeout:      ScanTimeout,
		ConnectTimeout:   ConnectTimeout,
		OperationTimeout: OperationTimeout,
		MTU:              DefaultMTU,
		Logger:           slog.Default(),
	}
}

// phoneKeyHandle holds a reference to a key on the phone.
type phoneKeyHandle struct {
	credentialID []byte
	algorithm    int
}

func (h *phoneKeyHandle) CredentialID() []byte {
	return h.credentialID
}

func (h *phoneKeyHandle) Algorithm() int {
	return h.algorithm
}

// BackendID returns the identifier of the backend that manages this key.
func (h *phoneKeyHandle) BackendID() xkms.BackendType {
	return BackendTypePhone
}

// PhoneKeyBackend implements FIDO2KeyBackend for phone-based key storage.
type PhoneKeyBackend struct {
	cfg *PhoneKeyBackendConfig
	log *slog.Logger

	// mu guards the state below. It is never held while the phone is being
	// connected, so a caller can always look at the state and leave.
	mu sync.RWMutex

	// connecting is the connect that is running, nil when there is none.
	connecting *sharedConnect

	// directSlot serializes the direct request path's encrypt/send/decrypt
	// sequence: its one slot is held for a whole exchange. A Noise CipherState advances a monotonic nonce per message and
	// is not concurrent-safe — MessageRouter says so at its own sendMu and
	// takes it for exactly this reason. The direct path admits concurrent
	// leaseholders and had no equivalent, so two signing operations could
	// interleave their nonce advancement and pair responses with the wrong
	// request.
	//
	// It spans SendAndReceive deliberately: the response belongs to the
	// request that produced the nonce, so releasing before the round trip
	// would order the frames and still mismatch the answers. Close does NOT
	// take it, so a stalled device cannot make it block shutdown. Connect
	// does, so no exchange of a lost session is on the link during the next
	// handshake.
	directSlot chan struct{}
	transport  pairingproto.Transport
	session    *bootstrap.NoiseSession

	// live is the current session generation, with its channel. transport and
	// session are the same objects for every connection, so this is what tells
	// one session from the next: a request and a notice of a lost link carry
	// the generation they belong to. The handshake and the teardown use
	// transport and session; everything between them uses the channel of the
	// generation. Guarded by mu; never nil.
	live *liveSession

	// ownedKey is the static key this backend destroys on Close — either one
	// the caller transferred by setting OwnsStaticKey, or one the constructor
	// generated because none was supplied. Nil when the key is borrowed.
	//
	// Ownership lives here rather than being written back into the caller's
	// config. A config is an input and callers reasonably reuse one across
	// constructions; a cfg that silently gained a key after a successful
	// construction would hand the next backend a key the previous one owns
	// and will destroy.
	ownedKey *bootstrap.NoiseStaticKey

	// ops counts operations that took a reference to session and transport
	// and are still using them outside mu — SendRequest encrypts, does a bus
	// round trip, then decrypts, far too long to hold the lock. Close drains
	// this before clearing the session or destroying an owned key, and the
	// drain is bounded: an operation blocked in a Transport that Close did
	// not manage to unblock must not hang shutdown forever.
	ops lifecycle.Drain

	// closeOnce/closeErr latch the shutdown outcome so concurrent and repeat
	// callers see one result and only one of them releases the static key.
	closeOnce   sync.Once
	closeErr    error
	handles     map[string]*phoneKeyHandle // hex(credentialID) -> handle
	router      *pairing.MessageRouter     // nil = unidirectional mode
	notifier    notify.Notifier
	auditLogger audit.Logger

	// routerHandler serves the phone's inbound requests. It is kept so that a
	// reconnect can route to it again. Set with router.
	routerHandler pairing.RequestHandler

	connected atomic.Bool
	closed    atomic.Bool
}

// sharedConnect is one connect, shared by every caller that asks for a
// connection while it runs.
type sharedConnect struct {
	// cancel ends the attempt. Close uses it.
	cancel context.CancelFunc

	// done is closed when the attempt is over. err is its result and may be
	// read from then on.
	done chan struct{}
	err  error

	// abandoned is set with err when the attempt failed after the context of
	// the caller that ran it ended. That says nothing about the phone, so it
	// is no result for the callers that waited.
	abandoned bool
}

// liveSession is one session generation, from the handshake that created it
// until it is lost.
type liveSession struct {
	// channel is the one channel of this session, over transport. Every use of
	// the session goes through it: the liveness proof, the router, the direct
	// exchanges and the keys of both sides. Both are nil only in the
	// generation a backend has before its first connection.
	channel   pairing.Channel
	transport *sessionTransport

	// ctx ends when the session is lost. The router's reads and the direct
	// exchanges of this session run under it.
	ctx context.Context
	end context.CancelFunc

	// unproven is set when a caller gave up on a request before the phone
	// answered it. The session may be fine or dead; the next operation finds
	// out before it relies on it.
	unproven atomic.Bool

	// readFailure is the transport error that ended the reads of the
	// session's router, or nil.
	readFailure atomic.Pointer[error]
}

func newLiveSession() *liveSession {
	ctx, cancel := context.WithCancel(context.Background())
	return &liveSession{ctx: ctx, end: cancel}
}

// establishSession returns the generation of the session that the handshake
// over transport just completed, with its channel. beginSession makes it the
// current one.
func (b *PhoneKeyBackend) establishSession(transport pairingproto.Transport, session *bootstrap.NoiseSession) *liveSession {
	live := newLiveSession()
	live.transport = &sessionTransport{Transport: transport, ctx: live.ctx, failed: func(cause error) {
		live.readFailure.Store(&cause)
		go b.sessionLost(live, cause)
	}}
	live.channel = pairing.NewNoiseChannel(live.transport, session)
	return live
}

// lost reports whether the session is over.
func (s *liveSession) lost() bool { return s.ctx.Err() != nil }

// NewPhoneKeyBackend creates a new phone key backend using BLE transport.
// On platforms without BLE support (built without the "ble" tag), this
// returns ErrBLEUnavailable.
func NewPhoneKeyBackend(cfg *PhoneKeyBackendConfig) (*PhoneKeyBackend, error) {
	if cfg == nil {
		cfg = DefaultPhoneKeyBackendConfig()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	// Ownership has already transferred by the time we get here, so the BLE
	// transport failing below must not strand the key.
	var backend *PhoneKeyBackend
	defer func() {
		if backend == nil {
			releaseOwnedKey(cfg)
		}
	}()

	// Create BLE transport
	transport, err := NewBLETransport(&BLETransportConfig{
		DeviceAddress:    cfg.DeviceAddress,
		ScanTimeout:      cfg.ScanTimeout,
		ConnectTimeout:   cfg.ConnectTimeout,
		OperationTimeout: cfg.OperationTimeout,
		MTU:              cfg.MTU,
		Logger:           cfg.Logger,
	})
	if err != nil {
		return nil, err
	}

	backend, err = newPhoneKeyBackend(cfg, transport)
	return backend, err
}

// NewPhoneKeyBackendWithTransport creates a new phone key backend with a
// pre-configured transport. This allows using any Transport implementation
// (BLE, TCP, or custom) as the communication layer. The caller is responsible
// for establishing the transport-level connection before calling Connect()
// on non-BLE transports.
func NewPhoneKeyBackendWithTransport(cfg *PhoneKeyBackendConfig, transport pairingproto.Transport) (*PhoneKeyBackend, error) {
	if cfg == nil {
		cfg = DefaultPhoneKeyBackendConfig()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if transport == nil {
		// Ownership transferred with the config, so rejecting it here still
		// has to release the key.
		releaseOwnedKey(cfg)
		return nil, ErrNotConnected
	}

	return newPhoneKeyBackend(cfg, transport)
}

// releaseOwnedKey destroys cfg's static key when the caller transferred
// ownership by setting OwnsStaticKey. It is idempotent — it clears the field —
// so a nested constructor that already released is not freed twice, and it is
// safe on a nil key.
//
// Every path that can fail after ownership transfers has to call this. Close is
// unreachable when there is no backend, so the constructor is the only place
// left that can release the pages.
func releaseOwnedKey(cfg *PhoneKeyBackendConfig) {
	if cfg == nil || !cfg.OwnsStaticKey {
		return
	}
	cfg.LocalStaticKey.Destroy()
	cfg.LocalStaticKey = nil
}

// newPhoneKeyBackend is the internal constructor shared by both public
// constructors. It initializes the Noise session and assembles the backend.
func newPhoneKeyBackend(cfg *PhoneKeyBackendConfig, transport pairingproto.Transport) (*PhoneKeyBackend, error) {
	// Ownership transfers on entry, so construction failing must not strand
	// the key: the caller set OwnsStaticKey precisely because it kept no
	// reference of its own, and Close is unreachable when there is no backend.
	// Resolve the key and settle who releases it, without writing either back
	// into the caller's config.
	//
	// A nil key is generated here rather than inside NewNoiseSession, where it
	// would not be reachable from the backend and nothing could ever destroy
	// it — the config's documented "if nil, a new key will be generated" would
	// quietly opt out of the whole protected-key lifecycle.
	staticKey := cfg.LocalStaticKey
	var ownedKey *bootstrap.NoiseStaticKey
	switch {
	case staticKey == nil:
		generated, err := bootstrap.GenerateNoiseStaticKey()
		if err != nil {
			return nil, errors.Join(err, transport.Close())
		}
		staticKey, ownedKey = generated, generated // we made it, we own it
	case cfg.OwnsStaticKey:
		// The caller transferred it, so CONSUME it. Leaving the pointer in
		// the config gives the next construction from that same config a
		// second owner for the same protected pages, and whichever backend
		// closes first frees pages the other's Noise session is still
		// reading. Callers do reuse configs — that is what a config is.
		//
		// This is the mirror of the write-back hazard, not a repeat of it:
		// the earlier bug ADDED a generated key the caller never supplied,
		// where this REMOVES one the caller explicitly gave away. The failure
		// paths already clear the field through releaseOwnedKey, so the
		// config was always consumable; the success path just was not doing
		// it.
		//
		// OwnsStaticKey is deliberately left alone. With no key present it
		// changes nothing: a nil key is generated and owned regardless.
		ownedKey = staticKey
		cfg.LocalStaticKey = nil
	}

	constructed := false
	defer func() {
		if !constructed {
			// ownedKey is the only reference by this point — either we
			// generated it, or the transfer above took it out of the config.
			ownedKey.Destroy()
		}
	}()

	// Validate trust settings: if no expected remote key and trust-new-devices is false,
	// reject the connection to prevent connecting to unknown devices.
	if len(cfg.ExpectedRemoteStatic) == 0 && !cfg.TrustNewDevices {
		return nil, errors.Join(ErrUntrustedDevice, transport.Close())
	}

	// Create Noise session with empty prologue initially.
	// The prologue will be set during the pre-handshake identity exchange
	// in performHandshake, which sends our public key to Android and receives
	// the device's attestation fingerprint. This enables trusted device binding
	// for reconnections while allowing empty prologue for initial pairing.
	session, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{
		LocalStaticKey:       staticKey,
		ExpectedRemoteStatic: cfg.ExpectedRemoteStatic,
		IsInitiator:          true,
		Prologue:             nil, // Set during identity exchange
	})
	if err != nil {
		return nil, errors.Join(err, transport.Close())
	}

	constructed = true
	backend := &PhoneKeyBackend{
		cfg:         cfg,
		ownedKey:    ownedKey,
		log:         cfg.Logger.With("component", "phone_backend"),
		transport:   transport,
		session:     session,
		directSlot:  make(chan struct{}, 1),
		live:        newLiveSession(),
		handles:     make(map[string]*phoneKeyHandle),
		notifier:    cfg.Notifier,
		auditLogger: cfg.AuditLogger,
	}
	return backend, nil
}

// sessionTransport is the transport under the channel of one session. Its
// SendAndReceive carries the exchanges of the direct path, its Receive the
// reads of the session's router.
type sessionTransport struct {
	pairingproto.Transport

	// ctx ends when the session is lost. The router's receive loop reads with
	// a background context; reading with ctx instead lets a lost session end
	// that read without closing the transport.
	ctx context.Context

	// failed is called with the error of a read that fails while ctx is
	// live. The router stops at the first one, so it is called once. It runs
	// on the router's receive loop and must not wait for the router.
	failed func(cause error)

	// log gets the sizes of the encrypted messages of an exchange, which only
	// the transport sees. It is nil until the session is the current one, so
	// the liveness proof before that logs none.
	log *slog.Logger
}

// SendAndReceive runs one exchange and logs the sizes of its messages.
func (t *sessionTransport) SendAndReceive(ctx context.Context, message []byte) ([]byte, error) {
	if t.log == nil {
		return t.Transport.SendAndReceive(ctx, message)
	}
	t.log.Debug("request encrypted", "ciphertext_len", len(message))
	t.log.Debug("sending request to phone...")
	response, err := t.Transport.SendAndReceive(ctx, message)
	if err != nil {
		return nil, err
	}
	t.log.Debug("received response from phone", "ciphertext_len", len(response))
	return response, nil
}

// Receive waits for the next message until the session is lost. A
// transport can limit how long one read takes: running into that limit while
// the link is up only means the phone had nothing to say, so it reads again.
func (t *sessionTransport) Receive(context.Context) ([]byte, error) {
	link, canTell := t.Transport.(interface{ IsConnected() bool })
	for {
		message, err := t.Transport.Receive(t.ctx)
		idle := errors.Is(err, ErrTimeout) && t.ctx.Err() == nil && canTell && link.IsConnected()
		if idle {
			continue
		}
		if err != nil && t.ctx.Err() == nil {
			t.failed(err)
		}
		return message, err
	}
}

// acquireSession takes a reference to the session live and returns its
// channel, so it can be used outside mu without Close tearing it down
// underneath. The release function must be called exactly once; until it is,
// Close blocks rather than clearing the session or destroying an owned key.
//
// It reports false once the backend is closed or disconnected, and when
// another session has replaced live.
func (b *PhoneKeyBackend) acquireSession(live *liveSession) (pairing.Channel, func(), bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed.Load() || b.transport == nil || live != b.live || live.channel == nil {
		return nil, nil, false
	}

	b.ops.Add()

	release := func() {
		b.mu.Lock()
		defer b.mu.Unlock()

		b.ops.Done()
	}
	return live.channel, release, true
}

// Type returns the backend type.
func (b *PhoneKeyBackend) Type() xkms.BackendType {
	return BackendTypePhone
}

// HandlesUserVerificationFor reports whether backendID names this backend: every
// phone key operation is gated by the phone's biometric, so a credential this
// backend owns is verified whenever it is used.
func (b *PhoneKeyBackend) HandlesUserVerificationFor(backendID xkms.BackendType) bool {
	return backendID == b.Type() && b.Capabilities().HandlesUserVerification
}

// HandlesUserPresenceFor reports whether backendID names this backend: the
// phone's biometric prompt on every key operation is also the presence check.
func (b *PhoneKeyBackend) HandlesUserPresenceFor(backendID xkms.BackendType) bool {
	return backendID == b.Type() && b.Capabilities().HandlesUserPresence
}

// Capabilities returns the backend capabilities.
func (b *PhoneKeyBackend) Capabilities() keybackend.FIDO2KeyCapabilities {
	return keybackend.FIDO2KeyCapabilities{
		SupportedAlgorithms:     []int{pairingproto.COSEAlgES256, pairingproto.COSEAlgES384, pairingproto.COSEAlgES512},
		SupportsExport:          false, // Keys never leave the phone's secure element
		SupportsImport:          false, // Cannot import keys to phone
		SupportsAttestation:     false, // Phone provides its own attestation
		HardwareBacked:          true,  // Phone uses hardware secure element
		HandlesUserPresence:     true,  // Phone biometric IS the user presence check
		HandlesUserVerification: true,  // Phone biometric IS the user verification
		// The phone prompts for biometric during Sign/GenerateKey operations.
		// This serves as both user presence (UP) and user verification (UV)
		// for that operation only: there is no standalone "verify the user"
		// RPC, so the authenticator mints no pinUvAuthToken from it (#1145).
		// No separate desktop notification needed - similar to YubiKey where
		// the touch is the only user interaction required.
	}
}

// Connect establishes a connection to the phone.
// For BLE transports, this includes scanning, connecting, and performing the
// Noise handshake with automatic retry logic for BlueZ D-Bus issues.
// For non-BLE transports (e.g., TCP), Connect performs only the Noise
// handshake, after dialing a transport that has Connect(context.Context) and
// is not connected at the network level.
// Concurrent callers share one connect: the first one makes it, and the ones
// that arrive while it runs get its result, a failure included. A caller that
// waits returns when its own ctx ends. A call made after a failure tries again.
func (b *PhoneKeyBackend) Connect(ctx context.Context) error {
	attemptCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	for {
		attempt, first, err := b.joinConnect(ctx, cancel)
		if err != nil || attempt == nil {
			return err
		}
		if first {
			return b.runConnect(attemptCtx, attempt)
		}
		select {
		case <-attempt.done:
			if !attempt.abandoned {
				return attempt.err
			}
			// The caller that ran it gave up. This one did not.
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// joinConnect returns the running attempt, or a new one the caller has to run
// with runConnect when first is true. Without an attempt and an error the
// backend is connected already.
func (b *PhoneKeyBackend) joinConnect(ctx context.Context, cancel context.CancelFunc) (attempt *sharedConnect, first bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed.Load() {
		return nil, false, ErrBackendClosed
	}
	if b.transport == nil {
		return nil, false, ErrNotConnected
	}
	// A session that is up is in use: another handshake would end it.
	if b.connected.Load() {
		return nil, false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if b.connecting != nil {
		return b.connecting, false, nil
	}

	// The attempt uses transport and session outside mu, so it holds a lease
	// on them as every operation does.
	b.ops.Add()
	b.connecting = &sharedConnect{cancel: cancel, done: make(chan struct{}), err: ErrConnectionFailed}
	return b.connecting, true, nil
}

// runConnect makes the connection of attempt and hands the result to every
// caller that waits for it.
func (b *PhoneKeyBackend) runConnect(ctx context.Context, attempt *sharedConnect) error {
	defer func() {
		b.mu.Lock()
		if b.connecting == attempt {
			b.connecting = nil
		}
		b.ops.Done()
		b.mu.Unlock()
		close(attempt.done)
	}()

	err := b.connectLink(ctx)
	if err != nil && b.closed.Load() && !errors.Is(err, ErrBackendClosed) {
		err = errors.Join(ErrBackendClosed, err)
	}
	attempt.err = err
	attempt.abandoned = err != nil && ctx.Err() != nil
	return err
}

// connectLink connects the transport, runs the handshake and makes the new
// session the current one. Only the running sharedConnect calls it, without
// b.mu.
func (b *PhoneKeyBackend) connectLink(ctx context.Context) error {
	transport, _ := b.link()
	if transport == nil {
		return ErrBackendClosed
	}

	// Nothing left over from a lost session may still use the transport, or
	// it would take the handshake's messages.
	releaseLink, err := b.claimLink(ctx)
	if err != nil {
		return err
	}
	defer releaseLink()

	// Check if the transport supports BLE-specific operations.
	bleTransport, isBLE := asBLECapable(transport)
	if isBLE {
		return b.connectBLE(ctx, bleTransport)
	}

	// Non-BLE transport (e.g., TCP): the caller made the first network
	// connection. A lost session closed it, so a transport that can dial is
	// asked to; it does nothing while its connection is up.
	if dialer, ok := transport.(interface{ Connect(context.Context) error }); ok {
		if err := dialer.Connect(ctx); err != nil {
			return withContextError(ctx, err)
		}
	}
	live, err := b.performHandshake(ctx)
	if err != nil {
		// The handshake left the connection dead or halfway through an
		// exchange. The next Connect starts on a fresh one.
		b.disconnectLink(transport)
		return withContextError(ctx, err)
	}

	if err := b.beginSession(live); err != nil {
		return err
	}
	b.log.Info("connected to phone via transport")

	// Log connection established
	if b.auditLogger != nil {
		if auditErr := b.auditLogger.LogConnectionEvent(
			audit.OpConnectionEstablished,
			b.cfg.DeviceAddress,
			b.cfg.DeviceName,
			map[string]any{
				"transport": "non-ble",
			},
		); auditErr != nil {
			return auditErr
		}
	}

	return nil
}

// The limits of one BLE connect. Only the phone that is the paired one ends the
// search early, so both hold with any number of phones nearby.
const (
	// maxConnectRounds is the number of scans whose phones are tried. BlueZ can
	// hold a broken D-Bus object of a device, which takes a removal and a fresh
	// scan to get rid of.
	maxConnectRounds = 3

	// maxPhoneConnects is the number of connections to phones, over all rounds.
	maxPhoneConnects = 8
)

// pairedPhoneScanner is implemented by a BLECapableTransport whose scan can go
// on after the first phone. A transport without it is scanned with Scan.
type pairedPhoneScanner interface {
	// ScanUntil returns every phone found within the scan time. It ends early
	// when it finds the phone at address, and an empty address is none.
	ScanUntil(ctx context.Context, address string) ([]ScanResult, error)
}

// phoneCandidate is a phone to connect to.
type phoneCandidate struct {
	address string
	found   bool // the scan found the phone; otherwise address is the saved one
}

// phoneSearch is the state of one BLE connect.
type phoneSearch struct {
	connects int // connections asked of the transport
	refused  map[string]error
	lastErr  error // newest failure that says nothing about the identity
}

// refuse records that the phone at address failed the identity check.
func (p *phoneSearch) refuse(address string, cause error) {
	if p.refused == nil {
		p.refused = make(map[string]error)
	}
	p.refused[strings.ToUpper(address)] = cause
}

// isRefused reports whether the phone at address failed the identity check.
func (p *phoneSearch) isRefused(address string) bool {
	_, refused := p.refused[strings.ToUpper(address)]
	return refused
}

// failure returns the error of a search that found no phone to use.
func (p *phoneSearch) failure() error {
	if len(p.refused) > 0 {
		causes := slices.Collect(maps.Values(p.refused))
		// Phones were found, so that one scan found none is not the reason.
		if p.lastErr != nil && !errors.Is(p.lastErr, ErrDeviceNotFound) {
			causes = append(causes, p.lastErr)
		}
		return &noPairedPhoneError{refused: len(p.refused), cause: errors.Join(causes...)}
	}
	if p.lastErr != nil {
		return p.lastErr
	}
	return ErrConnectionFailed
}

// noPairedPhoneError reports that phones were found and none passed the
// identity check. It matches ErrUntrustedDevice and the failures of the phones.
type noPairedPhoneError struct {
	refused int // phones that failed the identity check
	cause   error
}

func (e *noPairedPhoneError) Error() string {
	return fmt.Sprintf("phone: phones were found, but none is the paired one (%d failed the identity check): %v", e.refused, e.cause)
}

func (e *noPairedPhoneError) Unwrap() []error { return []error{ErrUntrustedDevice, e.cause} }

// identityError marks a failure as the verdict of the identity check: the phone
// answered and is not the paired one. It matches sentinel, if there is one, and
// cause, whose text it keeps.
type identityError struct {
	sentinel error
	cause    error
}

func (e *identityError) Error() string { return e.cause.Error() }

func (e *identityError) Unwrap() []error {
	if e.sentinel == nil {
		return []error{e.cause}
	}
	return []error{e.sentinel, e.cause}
}

// failedIdentity reports whether err is a verdict of the identity check, and
// not a fault of the link, which says nothing about the phone.
func failedIdentity(err error) bool {
	var verdict *identityError
	return errors.As(err, &verdict) || errors.Is(err, ErrUntrustedDevice) || errors.Is(err, ErrStaticKeyMismatch)
}

// hasPairingRecord reports whether the configuration tells which phone is the
// paired one.
func (b *PhoneKeyBackend) hasPairingRecord() bool {
	return len(b.cfg.ExpectedRemoteStatic) > 0 || len(b.cfg.ExpectedDeviceFingerprint) > 0
}

// connectBLE performs the BLE-specific connection flow: it scans, and connects
// to the phones found until one passes the handshake. A phone that failed the
// identity check is not tried again. After any other failure the phones are
// scanned and tried again, because a BlueZ D-Bus issue may be the cause.
func (b *PhoneKeyBackend) connectBLE(ctx context.Context, bleTransport BLECapableTransport) error {
	var search phoneSearch
	savedEntryChecked := false

	for round := 1; round <= maxConnectRounds; round++ {
		if round > 1 {
			b.log.Info("scanning again for the phone", "attempt", round)
		}

		phones, complete, err := b.scanForPhones(ctx, bleTransport, &search)
		// The phone's public address often has cached classic Bluetooth records
		// that create broken D-Bus objects for BLE connections. Such an entry
		// is removed once for each connect, and only when the scan found the
		// phone at the saved address: nothing ties the entry to a phone that
		// advertises another one. The removal takes the scan result with it.
		if !savedEntryChecked && ctx.Err() == nil && b.foundAtSavedAddress(phones) {
			savedEntryChecked = true
			if removeStaleEntry(bleTransport, phones[0].address) {
				phones, complete, err = b.scanForPhones(ctx, bleTransport, &search)
			}
		}
		// The scan does not report an ended context, and nothing after it
		// could still succeed.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return errors.Join(ctxErr, search.lastErr, err)
		}
		if err != nil {
			search.lastErr = err
			continue
		}

		// Another scan can only help when this one ended before its time, or
		// when a phone failed for another reason than its identity.
		again := !complete
		for i, phone := range phones {
			more := i < len(phones)-1
			live, err := b.tryPhone(ctx, bleTransport, &search, phone, len(phones) > 1, more || round < maxConnectRounds)
			if err == nil {
				return b.useConnectedPhone(bleTransport, phone.address, live)
			}
			if ctx.Err() != nil {
				return withContextError(ctx, err)
			}
			if b.hasPairingRecord() && failedIdentity(err) {
				search.refuse(phone.address, err)
			} else {
				search.lastErr = err
				again = true
			}
			if search.connects >= maxPhoneConnects {
				return search.failure()
			}
		}
		if !again {
			break
		}
	}
	return search.failure()
}

// foundAtSavedAddress reports whether the scan found the phone to try first at
// the saved address.
func (b *PhoneKeyBackend) foundAtSavedAddress(phones []phoneCandidate) bool {
	return len(phones) > 0 && phones[0].found && strings.EqualFold(phones[0].address, b.cfg.DeviceAddress)
}

// tryPhone connects to phone and runs the handshake, which verifies the phone's
// static key when one is expected, and the live attestation when it is
// required. After a failure the link is closed. With several phones in the scan
// one that does not answer must not use up the time of the others. retry tells
// that another connection may follow.
func (b *PhoneKeyBackend) tryPhone(ctx context.Context, bleTransport BLECapableTransport, search *phoneSearch, phone phoneCandidate, several, retry bool) (*liveSession, error) {
	// The saved address (from pairing config) goes along for the log: it
	// differs when Android has rotated its RPA
	tried, err := b.connectDevice(ctx, bleTransport, phone.address, phone.found)
	if tried {
		search.connects++
	}
	if err != nil {
		b.log.Warn("connection failed", "address", phone.address, "error", err, "connect", search.connects)
		switch {
		case !tried:
			// No connection was tried, so there is nothing to recover from: a
			// disconnect could only end a link that this connect did not make.
		case ctx.Err() != nil:
			return nil, b.abandonConnect(ctx, bleTransport, err)
		case errors.Is(err, ErrDBusStaleObject):
			// The BlueZ object of the device is broken; the transport cleared
			// it unless it holds a bond. A fresh scan should find the device
			// again.
			b.log.Info("stale D-Bus object, the device needs a new scan")
		case retry:
			// Clear stale D-Bus state from the failed connection.
			b.recoverDevice(bleTransport, phone.address, phone.found)
		}
		return nil, err
	}

	var limit time.Duration
	if several {
		limit = b.cfg.ConnectTimeout
	}
	live, err := b.performHandshakeWithin(ctx, limit)
	if err == nil {
		return live, nil
	}
	b.log.Warn("handshake failed", "address", phone.address, "error", err, "connect", search.connects)
	switch {
	case ctx.Err() != nil:
		return nil, b.abandonConnect(ctx, bleTransport, err)
	case b.hasPairingRecord() && failedIdentity(err):
		// The link works and the phone is another one. Its BlueZ entry is not
		// ours to remove.
		if disconnectErr := bleTransport.Disconnect(); disconnectErr != nil {
			b.log.Warn("failed to disconnect BLE device", "address", phone.address, "error", disconnectErr)
		}
	default:
		// A timed-out BLE write goroutine can leave a pending D-Bus
		// operation that blocks all future writes with "In Progress".
		// The recovery drops a device the scan found from BlueZ, with its
		// cached GATT handles and stale D-Bus state, unless it may hold a
		// bond.
		b.recoverDevice(bleTransport, phone.address, phone.found)
	}
	return nil, err
}

// useConnectedPhone makes live, the session with the phone at address, the
// current one.
func (b *PhoneKeyBackend) useConnectedPhone(bleTransport BLECapableTransport, address string, live *liveSession) error {
	// A phone that proved the paired static key keeps the BlueZ trust the
	// transport granted to connect; without an expected key nothing was
	// proved and the transport's Close revokes the grant.
	if len(b.cfg.ExpectedRemoteStatic) > 0 {
		if keeper, ok := optionalBLE(bleTransport).(interface{ KeepTrust() }); ok {
			keeper.KeepTrust()
		}
	}
	if err := b.beginSession(live); err != nil {
		return err
	}
	b.log.Info("connected to phone", "address", address)

	// Log connection established
	if b.auditLogger != nil {
		if auditErr := b.auditLogger.LogConnectionEvent(
			audit.OpConnectionEstablished,
			address,
			b.cfg.DeviceName,
			map[string]any{
				"transport": "ble",
				"mtu":       b.cfg.MTU,
			},
		); auditErr != nil {
			return auditErr
		}
	}
	return nil
}

// removeStaleEntry cleans the BlueZ entry of address and reports whether the
// device has to be scanned again. A transport that does not tell whether it
// removed the entry may have done so.
func removeStaleEntry(bleTransport BLECapableTransport, address string) bool {
	if remover, ok := bleTransport.(StaleEntryRemover); ok {
		return remover.RemoveStaleBlueZEntry(address)
	}
	bleTransport.CleanStaleBlueZEntry(address)
	return true
}

// connectDevice connects to address. Without a scan match (found is false) that
// is the saved address, and only an UnconfirmedConnector connects to it: any
// other transport may remove its entry, so the attempt ends with
// ErrDeviceNotFound instead. tried reports whether the transport was asked to
// connect.
func (b *PhoneKeyBackend) connectDevice(ctx context.Context, bleTransport BLECapableTransport, address string, found bool) (tried bool, err error) {
	if !found {
		connector, ok := optionalBLE(bleTransport).(UnconfirmedConnector)
		if !ok {
			return false, &WrappedError{Msg: "the transport cannot connect without a scan match", Err: ErrDeviceNotFound}
		}
		return true, connector.ConnectUnconfirmed(ctx, address)
	}
	return true, bleTransport.ConnectWithBondedAddress(ctx, address, b.cfg.DeviceAddress)
}

// recoverDevice clears what a failed connect or handshake left behind. The
// BlueZ entry of address is removed only when the scan of the attempt found
// the phone there. Otherwise the phone may just be out of range, and the entry
// is disconnected and kept.
func (b *PhoneKeyBackend) recoverDevice(bleTransport BLECapableTransport, address string, found bool) {
	if !found {
		if err := bleTransport.Disconnect(); err != nil {
			b.log.Warn("failed to disconnect BLE device", "address", address, "error", err)
		}
		return
	}
	if err := bleTransport.DisconnectAndRemove(); err != nil {
		b.log.Warn("failed to disconnect and remove BLE device", "address", address, "error", err)
	}
}

// abandonConnect ends a connect whose context is over, cancelled or past its
// deadline. Neither says anything about the BlueZ entry, so the link is only
// disconnected: removing the device would delete its bond.
func (b *PhoneKeyBackend) abandonConnect(ctx context.Context, bleTransport BLECapableTransport, cause error) error {
	if err := bleTransport.Disconnect(); err != nil {
		b.log.Warn("failed to disconnect after an abandoned connect", "error", err)
	}
	return withContextError(ctx, cause)
}

// withContextError adds the error of an ended ctx to the failure it caused,
// so the caller can tell a cancel from a deadline.
func withContextError(ctx context.Context, cause error) error {
	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(cause, ctxErr) {
		return errors.Join(ctxErr, cause)
	}
	return cause
}

// claimLink waits until nothing of a lost session uses the transport: its
// message router has finished and no direct exchange is running. The caller
// then has the link to itself until it calls the returned function. A write
// that outlived its request is the transport's to wait for, before it
// connects again. Each of the two waits ends after routerShutdownTimeout, and
// at once when ctx is done: claimLink then returns the error of ctx and the
// link stays free. Must be called without b.mu.
func (b *PhoneKeyBackend) claimLink(ctx context.Context) (func(), error) {
	if err := b.joinLostRouter(ctx); err != nil {
		return nil, err
	}
	timer := time.NewTimer(routerShutdownTimeout)
	defer timer.Stop()
	select {
	case b.directSlot <- struct{}{}:
		release := func() { <-b.directSlot }
		if err := ctx.Err(); err != nil {
			release()
			return nil, err
		}
		return release, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		b.log.Error("cannot reconnect: a request of the lost session is still running")
		return nil, ErrConnectionFailed
	}
}

// beginSession makes live, the session the handshake just completed, the
// current one. A backend that was closed meanwhile gets no new session.
func (b *PhoneKeyBackend) beginSession(live *liveSession) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed.Load() {
		return ErrBackendClosed
	}
	live.transport.log = b.log
	b.live = live
	b.resumeRoutingLocked()
	b.connected.Store(true)
	// The attempt has done its work. When this session is lost already while
	// the attempt winds down, the next Connect needs one of its own.
	b.connecting = nil
	return nil
}

// activeSession returns the current session generation if it is connected. It
// never waits for a connect that is running: a caller that asks during one has
// no session.
func (b *PhoneKeyBackend) activeSession() (*liveSession, bool) {
	if !b.connected.Load() {
		return nil, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.live, b.connected.Load()
}

// link returns the transport and the session. Close takes them away: first the
// transport, and the session once nothing uses it any more.
func (b *PhoneKeyBackend) link() (pairingproto.Transport, *bootstrap.NoiseSession) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.transport, b.session
}

// disconnectLink closes the network connection of a transport that can be
// connected again, and leaves any other transport alone.
func (b *PhoneKeyBackend) disconnectLink(transport pairingproto.Transport) {
	link, ok := transport.(interface{ Disconnect() error })
	if !ok {
		return
	}
	if err := link.Disconnect(); err != nil {
		b.log.Warn("failed to disconnect the phone link", "error", err)
	}
}

// scanForPhones scans for xKey phones and returns the ones to try, in order.
// With a pairing record these are all the phones found, the most likely one
// first, without those that search already refused. Otherwise it is the first
// phone found. When the scan finds none it is the saved address, if there is
// one. complete reports that the scan used its whole time, so that another one
// would find nothing new.
func (b *PhoneKeyBackend) scanForPhones(ctx context.Context, bleTransport BLECapableTransport, search *phoneSearch) (phones []phoneCandidate, complete bool, err error) {
	// Android uses random resolvable private addresses that change periodically.
	// Always scan to find the current address, even if we have a saved address.
	// The Noise static key (ExpectedRemoteStatic) is used to verify identity.
	b.log.Debug("scanning for xKey devices")
	devices, complete, err := b.scanDevices(ctx, bleTransport, search)
	if err != nil || len(devices) == 0 {
		saved := b.cfg.DeviceAddress
		switch {
		case saved != "" && !search.isRefused(saved):
			// No scan result, so try a direct connection to the saved address
			b.log.Warn("scan found no device, trying saved address", "address", saved, "scan_error", err)
			return []phoneCandidate{{address: saved}}, complete, nil
		case err != nil:
			return nil, complete, err
		}
		return nil, complete, ErrDeviceNotFound
	}

	if b.hasPairingRecord() {
		devices = b.orderByLikelihood(devices)
	} else {
		devices = devices[:1]
	}
	for _, device := range devices {
		if search.isRefused(device.Address) {
			continue
		}
		b.log.Info("found xKey device via scan", "address", device.Address, "name", device.LocalName)
		phones = append(phones, phoneCandidate{address: device.Address, found: true})
	}
	return phones, complete, nil
}

// scanDevices runs one scan. With a pairing record the scan goes on after the
// first phone, and ends early only at the saved address, unless the phone there
// was refused. complete is false when the scan may have ended early.
func (b *PhoneKeyBackend) scanDevices(ctx context.Context, bleTransport BLECapableTransport, search *phoneSearch) (devices []ScanResult, complete bool, err error) {
	scanner, ok := optionalBLE(bleTransport).(pairedPhoneScanner)
	if !ok || !b.hasPairingRecord() {
		devices, err = bleTransport.Scan(ctx)
		return devices, false, err
	}

	saved := b.cfg.DeviceAddress
	if search.isRefused(saved) {
		saved = ""
	}
	// A scan that used up the time of ctx would leave none for the connect.
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		defer cancel()
	}
	devices, err = scanner.ScanUntil(ctx, saved)
	endedEarly := saved != "" && slices.ContainsFunc(devices, func(device ScanResult) bool {
		return strings.EqualFold(device.Address, saved)
	})
	return devices, !endedEarly, err
}

// orderByLikelihood returns devices with the one at the saved address first,
// then those with the saved name, then the others. Both values are only hints,
// which any device can advertise: the handshake decides.
func (b *PhoneKeyBackend) orderByLikelihood(devices []ScanResult) []ScanResult {
	rank := func(device ScanResult) int {
		switch {
		case strings.EqualFold(device.Address, b.cfg.DeviceAddress):
			return 0
		case device.LocalName != "" && device.LocalName == b.cfg.DeviceName:
			return 1
		}
		return 2
	}
	ordered := slices.Clone(devices)
	slices.SortStableFunc(ordered, func(x, y ScanResult) int { return rank(x) - rank(y) })
	return ordered
}

// performHandshake executes the Noise XX handshake using the centralized implementation.
// It includes a pre-handshake identity exchange to enable prologue binding for trusted
// device verification. It returns the new session with the channel that passed
// the liveness proof.
//
// Must be called without b.mu. Both call sites reach it from the running
// sharedConnect, whose lease keeps Close from clearing the session and
// destroying an owned static key underneath it.
func (b *PhoneKeyBackend) performHandshake(ctx context.Context) (*liveSession, error) {
	return b.performHandshakeWithin(ctx, 0)
}

// performHandshakeWithin is performHandshake with a limit for the time of the
// key exchange, where 0 is no limit. The live attestation is not part of it,
// because it waits for the user of the phone.
func (b *PhoneKeyBackend) performHandshakeWithin(ctx context.Context, limit time.Duration) (*liveSession, error) {
	transport, session := b.link()
	if transport == nil {
		return nil, ErrBackendClosed
	}
	cfg := &pairingproto.HandshakeConfig{
		Transport:           transport,
		Session:             session,
		Logger:              b.log,
		StripEnvelopeHeader: false, // Android sends raw Noise messages, no envelope
		EnvelopeHeaderSize:  0,
		// Identity exchange for prologue binding
		LocalStaticPublicKey:      session.LocalStaticPublicKey(),
		ExpectedDeviceFingerprint: b.cfg.ExpectedDeviceFingerprint,
	}
	handshakeCtx := ctx
	if limit > 0 {
		var cancel context.CancelFunc
		handshakeCtx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}
	if err := pairingproto.PerformHandshake(handshakeCtx, cfg); err != nil {
		// PerformHandshake reports another static key only in its text.
		if strings.Contains(err.Error(), ErrStaticKeyMismatch.Error()) {
			return nil, &identityError{sentinel: ErrStaticKeyMismatch, cause: err}
		}
		return nil, err
	}

	live := b.establishSession(transport, session)
	if err := b.proveLiveness(ctx, live.channel); err != nil {
		live.end()
		return nil, err
	}
	return live, nil
}

// proveLiveness runs the #129 challenge-response proof on channel, when the
// configuration requires it, before the backend is usable for anything.
//
// It sits here rather than at each Connect branch because both reach
// performHandshake: a check per branch is a check one branch can be missing
// from. The handshake above proves the peer holds the Noise key paired
// earlier; only this proves the peer holds the key that was ATTESTED, and that
// it holds it now — which is what a copied Noise key cannot supply.
//
// Must be called without b.mu, like its caller.
func (b *PhoneKeyBackend) proveLiveness(ctx context.Context, channel pairing.Channel) error {
	if !b.cfg.RequireLiveAttestation {
		return nil
	}
	if b.cfg.LiveAttest == nil {
		b.log.Error("live attestation is required for this device but no verifier was supplied")
		return ErrLiveAttestationUnavailable
	}

	binding, err := channel.ChannelBinding()
	if err != nil {
		return err
	}

	// The exchange goes straight through the channel rather than SendRequest,
	// which gates on b.connected — and the whole point is that this runs
	// BEFORE the backend is connected enough to serve anything.
	exchange := pairing.InlineExchange(channel)
	answered := false // the last request of the attestation got a response
	err = b.cfg.LiveAttest(ctx, func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
		resp, err := exchange(ctx, req)
		answered = err == nil
		return resp, err
	}, binding)
	if err != nil && answered && ctx.Err() == nil {
		return &identityError{cause: err}
	}
	return err
}

// VerifyUser implements keybackend.UserVerifier (ruling 167): it asks the
// connected phone to prove a biometric match with its user-verification key
// over the established session, and returns nil only when cfg.VerifyUser
// accepts the answer. The authenticator calls it before minting a
// pinUvAuthToken through getPinUvAuthTokenUsingUvWithPermissions.
//
// rpName is the relying party the token is requested for, sent in the
// request and bound into the signed transcript (ruling 180). A request
// with no RP — a permission that is not RP-scoped, such as credential
// management — names the authenticator itself, VerifyUserAuthenticatorName.
//
// Without a session, or with one whose link is down, it first connects with
// the existing pairing, as Sign does: a login asks for the user before it
// signs. A request that was sent is never sent again.
//
// A call that reached no decision about the user wraps
// keybackend.ErrUserVerificationUnavailable, so the authenticator spends no
// uvRetries on it (CTAP 2.1 §6.5.5.7.3): no verifier, a failed connect, an
// exchange the phone never answered — a lost connection or a timeout — a
// trust that could not be loaded, so no prompt was sent, or a revocation
// status list that could not be read, so the answer was never judged. A
// prompt the user dismissed on the phone wraps
// keybackend.ErrUserVerificationCancelled, which spends none either. Any
// other refused answer is returned as the verifier gave it.
func (b *PhoneKeyBackend) VerifyUser(ctx context.Context, rpName string) error {
	if b.cfg.VerifyUser == nil {
		b.log.Error("user verification was requested but no verifier was supplied")
		return userVerificationUnavailable(ErrUserVerifierUnavailable)
	}
	// Connect before the lease: the binding below must be the new session's.
	if err := b.connectToVerifyUser(ctx); err != nil {
		return err
	}

	// The binding and the request must belong to one session, so the request
	// is sent on the generation read here or not at all. The lease keeps
	// Close from tearing it down while the binding is read; the exchange
	// takes its own.
	live, up := b.activeSession()
	if !up {
		return userVerificationUnavailable(ErrNotConnected)
	}
	channel, release, ok := b.acquireSession(live)
	if !ok {
		return userVerificationUnavailable(ErrNotConnected)
	}
	defer release()

	binding, err := channel.ChannelBinding()
	if err != nil {
		return userVerificationUnavailable(err)
	}
	if rpName == "" {
		rpName = VerifyUserAuthenticatorName
	}
	// Derived from the caller's context, so its cancellation still ends the
	// exchange early.
	ctx, cancel := context.WithTimeout(ctx, verifyUserTimeout)
	defer cancel()
	exchange := func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
		return b.verifyUserExchange(ctx, live, req)
	}
	err = b.cfg.VerifyUser(ctx, exchange, binding, rpName)
	if errors.Is(err, xkms.ErrAndroidStatusListUnavailable) ||
		errors.Is(err, attestation.ErrUserVerificationTrustUnavailable) {
		return userVerificationUnavailable(err)
	}
	// A phone's refusal is typed by its code, so the caller can tell a
	// cancelled prompt from a lockout or a missing pairing (#1712).
	var rpcErr *pairingproto.RPCError
	if errors.As(err, &rpcErr) {
		err = &SentinelCauseError{Sentinel: pairingproto.MapVerifyUserRPCError(rpcErr), Cause: err}
	}
	if errors.Is(err, pairingproto.ErrUserCancelled) {
		return &keybackend.SentinelCauseError{Sentinel: keybackend.ErrUserVerificationCancelled, Cause: err}
	}
	return err
}

// verifyUserExchange is SendRequest for the verify-user exchange, on the
// session live whose binding the answer is checked against. A request the
// phone never answered is marked unavailable: the user was not refused.
func (b *PhoneKeyBackend) verifyUserExchange(ctx context.Context, live *liveSession, req *pairingproto.Request) (*pairingproto.Response, error) {
	resp, err := b.sendOn(ctx, live, req)
	if err != nil {
		// A host cancel is kept over the transport error it caused, so the
		// authenticator answers CTAP2_ERR_KEEPALIVE_CANCEL, not
		// CTAP1_ERR_OTHER (#1958).
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, errors.Join(context.Canceled, err)
		}
		return nil, userVerificationUnavailable(err)
	}
	return resp, nil
}

// userVerificationUnavailable marks cause as a user verification that
// reached no decision (keybackend.ErrUserVerificationUnavailable).
func userVerificationUnavailable(cause error) error {
	return &keybackend.SentinelCauseError{Sentinel: keybackend.ErrUserVerificationUnavailable, Cause: cause}
}

// EnableBidirectional starts bidirectional JSON-RPC routing using the
// provided request handler (typically a Bridge). It must be called after
// Connect() completes successfully. When enabled, SendRequest uses the
// MessageRouter instead of direct SendAndReceive.
//
// It is idempotent: enabling twice keeps the first router rather than starting
// a second. Replacing the router unconditionally used to orphan the first
// receive loop — Close then joined only the replacement and could destroy the
// static key while the orphan was still decrypting through it. Calling after
// Close, or before a session exists, is refused rather than starting a loop
// over a nil transport.
func (b *PhoneKeyBackend) EnableBidirectional(handler pairing.RequestHandler) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed.Load() {
		return ErrBackendClosed
	}
	// connected, not merely non-nil: the constructors populate transport and
	// session before Connect runs the handshake, so a nil check alone lets a
	// receive loop start pre-handshake and race Connect for the handshake
	// frames.
	if !b.connected.Load() || b.transport == nil || b.live.channel == nil {
		return ErrNotConnected
	}
	if b.router != nil {
		b.log.Debug("bidirectional message routing already enabled")
		return nil
	}

	b.startRouterLocked(handler)
	b.log.Info("bidirectional message routing enabled")
	return nil
}

// startRouterLocked starts a router for the current session. Must be called
// with b.mu held.
func (b *PhoneKeyBackend) startRouterLocked(handler pairing.RequestHandler) {
	b.routerHandler = handler
	b.router = pairing.NewMessageRouter(b.live.channel, handler, b.log)
	b.router.Start()
}

// stopRouterLocked signals the router to stop and ends its transport read. It
// does not wait. Must be called with b.mu held.
func (b *PhoneKeyBackend) stopRouterLocked() {
	if b.router == nil {
		return
	}
	b.router.Stop()
	b.live.end()
}

// joinLostRouter waits for the router of a lost session to finish, or until
// ctx is done. The stopped router stays in b.router until a new one replaces
// it, so Close still accounts for it. Must be called without b.mu.
func (b *PhoneKeyBackend) joinLostRouter(ctx context.Context) error {
	b.mu.Lock()
	router := b.router
	b.stopRouterLocked()
	b.mu.Unlock()

	if router == nil {
		return nil
	}

	// Join knows no context. When ctx ends first it goes on by itself, for
	// the rest of its timeout at most.
	joined := make(chan bool, 1)
	go func() { joined <- router.Join(routerShutdownTimeout) }()
	select {
	case ok := <-joined:
		if !ok {
			b.log.Error("cannot reconnect: the lost session's message router is still running")
			return ErrConnectionFailed
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// resumeRoutingLocked replaces a lost session's router with one for the new
// session and the same handler. Without a router it does nothing. Must be
// called with b.mu held, before the backend is marked connected.
func (b *PhoneKeyBackend) resumeRoutingLocked() {
	if b.router == nil {
		return
	}
	b.startRouterLocked(b.routerHandler)
	b.log.Info("bidirectional message routing resumed")
}

// SendRequest sends an encrypted request and receives the decrypted response.
// It uses the session that is up when it is called. Without one, also while a
// replacement is being connected, it returns ErrNotConnected and sends nothing.
func (b *PhoneKeyBackend) SendRequest(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
	live, up := b.activeSession()
	if !up {
		b.log.Error("SendRequest called but not connected")
		return nil, ErrNotConnected
	}
	return b.sendOn(ctx, live, req)
}

// sendOn is SendRequest on the session live. Once that session is lost
// nothing is sent, also when another one has replaced it by then: the caller
// may have bound the request to the session it named.
func (b *PhoneKeyBackend) sendOn(ctx context.Context, live *liveSession, req *pairingproto.Request) (*pairingproto.Response, error) {
	// Lease first, and hold it across the routed path as well. The router
	// encrypts through the same session, so a routed sender that skipped the
	// lease could resume inside MessageRouter.SendRequest after Close had
	// already freed the key's protected pages.
	channel, release, ok := b.acquireSession(live)
	if !ok {
		return nil, ErrNotConnected
	}
	defer release()

	b.mu.RLock()
	router, current := b.router, live == b.live && b.connected.Load()
	b.mu.RUnlock()
	if !current {
		return nil, ErrNotConnected
	}

	// If a MessageRouter is active, delegate to it for bidirectional routing.
	if router != nil {
		return b.sendRouted(ctx, live, router, req)
	}
	return b.sendDirect(ctx, live, channel, req)
}

// sendDirect runs one exchange on the direct path. A failure of the link or
// of the encryption ends the session. It is marked lost while the slot is
// still held, so a request waiting for the slot finds it lost and is not
// sent; the backend is told afterwards.
func (b *PhoneKeyBackend) sendDirect(ctx context.Context, live *liveSession, channel pairing.Channel, req *pairingproto.Request) (*pairingproto.Response, error) {
	select {
	case b.directSlot <- struct{}{}:
	case <-live.ctx.Done():
		return nil, ErrNotConnected
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	resp, lossCause, err := b.exchangeInSlot(ctx, live, channel, req)
	if lossCause != nil {
		b.sessionLost(live, lossCause)
	}
	return resp, err
}

// exchangeInSlot runs one exchange and frees the direct slot its caller took.
// lossCause is set when the failure means the session is lost.
func (b *PhoneKeyBackend) exchangeInSlot(ctx context.Context, live *liveSession, channel pairing.Channel, req *pairingproto.Request) (resp *pairingproto.Response, lossCause, err error) {
	defer func() {
		if lossCause != nil {
			live.end()
		}
		<-b.directSlot
	}()
	// The slot, the end of the session and the caller's cancel can be ready
	// together. Nothing is sent when either of the last two is.
	if live.lost() {
		return nil, nil, ErrNotConnected
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	// A loss noticed elsewhere ends the exchange too: its answer can no
	// longer arrive.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(live.ctx, cancel)()

	b.log.Debug("SendRequest starting",
		"method", req.Method,
		"id", req.ID,
	)

	// Encode request
	plaintext, err := pairingproto.EncodeRequest(req)
	if err != nil {
		b.log.Error("failed to encode request", "error", err)
		return nil, nil, ErrProtocolError
	}
	b.log.Debug("request encoded", "plaintext_len", len(plaintext))

	responsePlaintext, err := channel.SendAndReceive(ctx, plaintext)
	var unsealed *pairing.SealError
	var unopened *pairing.OpenError
	switch {
	case errors.As(err, &unsealed):
		b.log.Error("failed to encrypt request", "error", unsealed.Err)
		return nil, nil, unsealed.Err
	case errors.As(err, &unopened):
		b.log.Error("failed to decrypt response", "error", unopened.Err)
		return nil, unopened.Err, unopened.Err
	case err != nil:
		b.log.Error("SendAndReceive failed", "error", err)
		return nil, err, err
	}
	b.log.Debug("response decrypted", "plaintext_len", len(responsePlaintext))

	// Decode response
	resp, err = pairingproto.DecodeResponse(responsePlaintext)
	if err != nil {
		b.log.Error("failed to decode response", "error", err)
		return nil, nil, ErrInvalidResponse
	}

	b.log.Debug("SendRequest completed",
		"method", req.Method,
		"has_error", resp.Error != nil,
	)

	return resp, nil, nil
}

// sendRouted sends req through the message router. An RPC error the phone
// answered with arrives as a response, not as an error. A request that was
// refused before it was sent says nothing about the link either. Nor does one
// the caller cancelled, but the phone may have stopped answering before that:
// the session stays and is marked unproven. Any other failure, including a
// phone that did not answer in time, means the session is lost.
func (b *PhoneKeyBackend) sendRouted(ctx context.Context, live *liveSession, router *pairing.MessageRouter, req *pairingproto.Request) (*pairingproto.Response, error) {
	resp, err := router.SendRequest(ctx, req)
	switch {
	case err == nil:
		return resp, nil
	case errors.Is(err, pairingproto.ErrDuplicateRequestID),
		errors.Is(err, ErrProtocolError):
		return nil, err
	case errors.Is(err, context.Canceled) && ctx.Err() != nil:
		live.unproven.Store(true)
		return nil, err
	}
	b.log.Error("routed request failed", "method", req.Method, "error", err)
	b.sessionLost(live, err)
	if errors.Is(err, ErrBackendClosed) && !b.closed.Load() {
		// The router was stopped because the session was lost; the backend
		// itself is open and can reconnect.
		if cause := live.readFailure.Load(); cause != nil {
			return nil, *cause
		}
		return nil, ErrNotConnected
	}
	return nil, err
}

// sessionLost marks the Noise session unusable after a failed exchange or a
// link that went down. The next operation then reconnects with the existing
// pairing: the message router is stopped, the transport is disconnected so a
// BLE link reconnects and a socket link redials, and Connect runs a fresh
// handshake and routes to the same handler again.
//
// live is the session the failure belongs to. When another session has
// replaced it the notice is late and is ignored.
//
// The failed request itself is never sent again. The pairing protocol has
// no request identifier the phone deduplicates on, and a sign request that
// reached the phone may already have been approved by the user and produced
// a signature; resending it would ask for a second approval and produce a
// second signature. The caller gets the error and decides.
func (b *PhoneKeyBackend) sessionLost(live *liveSession, cause error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if live != b.live || !b.connected.CompareAndSwap(true, false) {
		return
	}
	b.log.Warn("phone session lost, the next request reconnects with the existing pairing", "error", cause)
	b.stopRouterLocked()
	live.end()
	b.disconnectLink(b.transport)
}

// ensureConnected connects with the existing pairing when no session is up.
// A session whose link is down (the phone restarted, the socket closed) is
// lost first, and so is one that is unproven and does not answer a ping. It
// runs before an operation sends anything, so reconnecting here cannot repeat
// a request.
func (b *PhoneKeyBackend) ensureConnected(ctx context.Context) error {
	if live, up := b.activeSession(); up {
		transport, _ := b.link()
		if live.lost() || !linkUp(transport) {
			b.sessionLost(live, ErrNotConnected)
		} else if live.unproven.Load() {
			b.probeSession(ctx, live)
			// A caller that gave up during the ping gets its own error, not
			// a request sent in its name.
			if err := ctx.Err(); err != nil {
				return err
			}
		}
	}
	if b.connected.Load() {
		return nil
	}
	b.log.Debug("not connected, connecting with the existing pairing")
	return b.Connect(ctx)
}

// sessionReady reports whether an operation can use the current session as it
// is, with nothing left for ensureConnected to do. It never waits: while
// another caller changes the state the answer is no, and ensureConnected finds
// out under the caller's context.
func (b *PhoneKeyBackend) sessionReady() bool {
	if !b.mu.TryRLock() {
		return false
	}
	live, transport := b.live, b.transport
	b.mu.RUnlock()
	return b.connected.Load() && !live.lost() && !live.unproven.Load() && linkUp(transport)
}

// probeSession asks the phone for a sign of life on an unproven session. Any
// answer proves it. No answer in time loses it, as for every other request.
func (b *PhoneKeyBackend) probeSession(ctx context.Context, live *liveSession) {
	ctx, cancel := context.WithTimeout(ctx, min(sessionProbeTimeout, b.cfg.OperationTimeout/4))
	defer cancel()
	if _, err := b.sendOn(ctx, live, pairingproto.NewRequest(pairingproto.MethodPing, nil)); err != nil {
		b.log.Warn("the phone did not answer after a cancelled request", "error", err)
		return
	}
	live.unproven.Store(false)
}

// connectToVerifyUser is ensureConnected for VerifyUser. The caller's cancel
// ends it at once, also while a Bluetooth call that takes no context is still
// running; that connect then stops by itself at its next step. A host cancel
// is kept over the error it caused, as in verifyUserExchange. Any other
// failure is marked unavailable: the user was never asked.
func (b *PhoneKeyBackend) connectToVerifyUser(ctx context.Context) error {
	if b.sessionReady() {
		return nil
	}
	connectCtx, cancel := context.WithTimeout(ctx, b.cfg.OperationTimeout)
	done := make(chan error, 1)
	go func() {
		defer cancel()
		done <- b.ensureConnected(connectCtx)
	}()

	var err error
	select {
	case err = <-done:
	case <-connectCtx.Done():
		// The goroutine cancels connectCtx when it finishes, so prefer its
		// result if there is one.
		select {
		case err = <-done:
		default:
			err = connectCtx.Err()
		}
	}
	if err == nil {
		return nil
	}
	b.log.Error("VerifyUser: connection failed", "error", err)
	if errors.Is(ctx.Err(), context.Canceled) {
		return errors.Join(context.Canceled, err)
	}
	return userVerificationUnavailable(err)
}

// linkUp reports whether the transport says its link is up. A transport that
// cannot tell is taken as up.
func linkUp(transport pairingproto.Transport) bool {
	link, ok := transport.(interface{ IsConnected() bool })
	return !ok || link.IsConnected()
}

// GenerateCredentialKey creates a new key pair on the phone.
func (b *PhoneKeyBackend) GenerateCredentialKey(algorithm int, credentialID []byte) (keybackend.KeyHandle, []byte, error) {
	if b.closed.Load() {
		return nil, nil, ErrBackendClosed
	}
	if len(credentialID) == 0 {
		return nil, nil, ErrInvalidCredentialID
	}

	// Validate algorithm
	if !b.isAlgorithmSupported(algorithm) {
		return nil, nil, ErrUnsupportedAlgorithm
	}

	ctx, cancel := context.WithTimeout(context.Background(), b.cfg.OperationTimeout)
	defer cancel()

	if err := b.ensureConnected(ctx); err != nil {
		return nil, nil, err
	}

	// Send generate request
	// Always require biometric for key generation - this is a sensitive operation
	req := pairingproto.NewRequest(pairingproto.MethodGenerateKey, &pairingproto.GenerateKeyParams{
		CredentialID:             credentialID,
		Algorithm:                algorithm,
		UserVerificationRequired: true,
	})

	resp, err := b.SendRequest(ctx, req)
	if err != nil {
		return nil, nil, err
	}

	if resp.Error != nil {
		b.log.Error("GenerateCredentialKey: phone returned error",
			"error_code", resp.Error.Code,
			"error_message", resp.Error.Message,
			"error_data", resp.Error.Data)
		return nil, nil, pairingproto.MapRPCError(resp.Error)
	}

	// Decode result
	result, err := pairingproto.DecodeResult[pairingproto.GenerateKeyResult](resp)
	if err != nil {
		return nil, nil, ErrInvalidResponse
	}

	// Create and store handle
	handle := &phoneKeyHandle{
		credentialID: credentialID,
		algorithm:    algorithm,
	}

	b.mu.Lock()
	b.handles[hex.EncodeToString(credentialID)] = handle
	b.mu.Unlock()

	b.log.Debug("key generation completed with biometric verification")
	return handle, result.PublicKeyCOSE, nil
}

// Sign creates a signature using a key on the phone.
// This always triggers biometric verification on the phone because Android Keystore
// with biometric binding requires biometric auth for every key use.
func (b *PhoneKeyBackend) Sign(handle keybackend.KeyHandle, algorithm int, data []byte) ([]byte, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}

	phoneHandle, ok := handle.(*phoneKeyHandle)
	if !ok {
		return nil, ErrInvalidKeyHandle
	}

	credIDHex := hex.EncodeToString(phoneHandle.credentialID)

	ctx, cancel := context.WithTimeout(context.Background(), b.cfg.OperationTimeout)
	defer cancel()

	if err := b.ensureConnected(ctx); err != nil {
		b.log.Error("Sign: connection failed", "error", err)
		return nil, err
	}

	// Send sign request
	// Note: data is the hash to sign (authenticator data + client data hash)
	// UserVerificationRequired must always be true because Android Keystore
	// with biometric binding requires biometric auth for every key operation.
	// Attempting to sign without biometric will result in a crypto error.
	b.log.Debug("Sign: sending request to phone",
		"credential_id", shortCredID(credIDHex),
		"data_hash_len", len(data))
	req := pairingproto.NewRequest(pairingproto.MethodSign, &pairingproto.SignParams{
		CredentialID:             phoneHandle.credentialID,
		DataHash:                 data,
		UserVerificationRequired: true,
	})

	resp, err := b.SendRequest(ctx, req)
	if err != nil {
		b.log.Error("Sign: request failed", "credential_id", shortCredID(credIDHex), "error", err)
		return nil, err
	}

	if resp.Error != nil {
		b.log.Error("Sign: phone returned error",
			"credential_id", shortCredID(credIDHex),
			"error_code", resp.Error.Code,
			"error_message", resp.Error.Message,
			"error_data", resp.Error.Data)
		return nil, pairingproto.MapRPCError(resp.Error)
	}

	// Decode result
	result, err := pairingproto.DecodeResult[pairingproto.SignResult](resp)
	if err != nil {
		b.log.Error("Sign: failed to decode result", "error", err)
		return nil, ErrInvalidResponse
	}

	b.log.Debug("Sign: completed with biometric verification",
		"credential_id", shortCredID(credIDHex),
		"signature_len", len(result.Signature))
	return result.Signature, nil
}

// LoadKey verifies a key exists on the phone.
func (b *PhoneKeyBackend) LoadKey(credentialID []byte, algorithm int) (keybackend.KeyHandle, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if len(credentialID) == 0 {
		return nil, ErrInvalidCredentialID
	}

	credIDHex := hex.EncodeToString(credentialID)

	// Check local cache first
	b.mu.RLock()
	if handle, ok := b.handles[credIDHex]; ok {
		b.mu.RUnlock()
		if handle.algorithm != algorithm {
			return nil, ErrUnsupportedAlgorithm
		}
		b.log.Debug("LoadKey: found in local cache", "credential_id", shortCredID(credIDHex))
		return handle, nil
	}
	b.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), b.cfg.OperationTimeout)
	defer cancel()

	if err := b.ensureConnected(ctx); err != nil {
		b.log.Error("LoadKey: connection failed", "error", err)
		return nil, err
	}

	// Send load request to verify key exists
	b.log.Debug("LoadKey: sending request to phone", "credential_id", shortCredID(credIDHex))
	req := pairingproto.NewRequest(pairingproto.MethodLoadKey, &pairingproto.LoadKeyParams{
		CredentialID: credentialID,
		Algorithm:    algorithm,
	})

	resp, err := b.SendRequest(ctx, req)
	if err != nil {
		b.log.Error("LoadKey: request failed", "credential_id", shortCredID(credIDHex), "error", err)
		return nil, err
	}

	if resp.Error != nil {
		b.log.Error("LoadKey: phone returned error",
			"credential_id", shortCredID(credIDHex),
			"error_code", resp.Error.Code,
			"error_message", resp.Error.Message,
			"error_data", resp.Error.Data)
		return nil, pairingproto.MapRPCError(resp.Error)
	}

	// Decode result
	result, err := pairingproto.DecodeResult[pairingproto.LoadKeyResult](resp)
	if err != nil {
		b.log.Error("LoadKey: failed to decode result", "error", err)
		return nil, ErrInvalidResponse
	}

	if !result.Exists {
		b.log.Error("LoadKey: key does not exist on phone", "credential_id", shortCredID(credIDHex))
		return nil, ErrKeyNotFound
	}

	// Create and cache handle
	handle := &phoneKeyHandle{
		credentialID: credentialID,
		algorithm:    algorithm,
	}

	b.mu.Lock()
	b.handles[credIDHex] = handle
	b.mu.Unlock()

	b.log.Debug("LoadKey: key verified and cached", "credential_id", shortCredID(credIDHex))
	return handle, nil
}

// DeleteKey removes a key from the phone.
func (b *PhoneKeyBackend) DeleteKey(handle keybackend.KeyHandle) error {
	if b.closed.Load() {
		return ErrBackendClosed
	}

	phoneHandle, ok := handle.(*phoneKeyHandle)
	if !ok {
		return ErrInvalidKeyHandle
	}

	ctx, cancel := context.WithTimeout(context.Background(), b.cfg.OperationTimeout)
	defer cancel()

	if err := b.ensureConnected(ctx); err != nil {
		return err
	}

	// Send delete request
	req := pairingproto.NewRequest(pairingproto.MethodDeleteKey, &pairingproto.DeleteKeyParams{
		CredentialID: phoneHandle.credentialID,
	})

	resp, err := b.SendRequest(ctx, req)
	if err != nil {
		return err
	}

	if resp.Error != nil {
		return pairingproto.MapRPCError(resp.Error)
	}

	// Remove from local cache
	b.mu.Lock()
	delete(b.handles, hex.EncodeToString(phoneHandle.credentialID))
	b.mu.Unlock()

	return nil
}

// ExportPrivateKey is not supported for phone backend.
func (b *PhoneKeyBackend) ExportPrivateKey(handle keybackend.KeyHandle) ([]byte, error) {
	return nil, ErrExportNotSupported
}

// ImportPrivateKey is not supported for phone backend.
func (b *PhoneKeyBackend) ImportPrivateKey(credentialID []byte, algorithm int, pkcs8Key []byte) (keybackend.KeyHandle, error) {
	return nil, ErrImportNotSupported
}

// Close closes the backend and releases resources.
//
// It returns ErrShutdownIncomplete when it could not confirm that every
// reader of the Noise session has finished — a receive loop still blocked in
// an uncancellable read, or an operation still in a bus round trip when the
// shutdown window expired. The backend IS closed either way and Close does
// not need calling again; the error says only that protected pages could not
// be freed safely.
//
// A caller that supplied the static key with OwnsStaticKey unset still owns
// it, and MUST NOT destroy it after an ErrShutdownIncomplete: the whole point
// of the error is that something may still be reading those pages. Retention
// lasts for the life of the process.
func (b *PhoneKeyBackend) Close() error {
	// Latched, so every caller observes the SAME outcome.
	//
	// The old shape returned nil to any caller after the first — including
	// one arriving while the first Close was still draining, and including a
	// second call after the first had reported ErrShutdownIncomplete. Both
	// told the owner of a BORROWED key that destroying it was safe while a
	// reader could still be using those pages, which is the exact fail-open
	// this error exists to prevent. Third component with this shape; the TCP
	// server and BLE peripheral latch for the same reason.
	//
	// MUST NOT be called from an operation this backend is draining: Close
	// waits for leases, and the latch makes a re-entrant caller wait for
	// Close. Bounded by the drain timeout rather than permanent, and the same
	// property net/http.Server.Shutdown has.
	b.closeOnce.Do(func() { b.closeErr = b.close() })
	return b.closeErr
}

func (b *PhoneKeyBackend) close() error {
	// Set before the drain so acquireSession admits no new leases.
	b.closed.Store(true)

	b.mu.Lock()
	defer b.mu.Unlock()

	// End a connect that is running, before the transport it uses is closed.
	// It has no session to give up yet, and gets none now. A call that ignores
	// its context can outlast this wait: closing the transport is what may
	// unblock it then, and its lease is drained below.
	if attempt := b.connecting; attempt != nil {
		attempt.cancel()
		b.mu.Unlock()
		timer := time.NewTimer(routerShutdownTimeout)
		select {
		case <-attempt.done:
		case <-timer.C:
			b.log.Warn("the running connect did not end before the shutdown")
		}
		timer.Stop()
		b.mu.Lock()
	}

	// Log connection closed before actually closing. OpConnectionClosed is
	// SeverityInformational: LogConnectionEvent returns nil for it today.
	// Logged defensively rather than propagated in case that classification
	// ever changes — close() must still release the transport, router, and
	// in-flight leases below even if the audit write failed; refusing to
	// shut down here would leak the resources this method exists to free.
	if b.auditLogger != nil && b.connected.Load() {
		if auditErr := b.auditLogger.LogConnectionEvent(
			audit.OpConnectionClosed,
			b.cfg.DeviceAddress,
			b.cfg.DeviceName,
			nil,
		); auditErr != nil {
			b.log.Error("audit log failed", "error", auditErr)
		}
	}

	b.connected.Store(false)
	b.handles = nil

	// Order matters, and getting it wrong makes the join useless. receiveLoop
	// is blocked in an uncancellable Receive, so signalling alone never wakes
	// an idle one — closing the transport is what does. Signal first so the
	// loop does not start another iteration, then close the transport to
	// unblock the read it is sitting in, and only then wait.
	//
	// Joining before the close meant an idle backend burned the full timeout,
	// concluded the loop was still running, and kept the key forever.
	b.stopRouterLocked()
	router := b.router
	b.router = nil

	// A direct request still waiting for its turn has no session to use.
	b.live.end()

	// Also unblocks any leaseholder's round trip rather than leaving it to
	// wait out its own timeout.
	if b.transport != nil {
		if closeErr := b.transport.Close(); closeErr != nil {
			b.log.Warn("transport close failed", "error", closeErr)
		}
		b.transport = nil
	}

	// routerJoined false means the loop may still be running and the key has
	// to stay resident.
	routerJoined := true
	if router != nil {
		routerJoined = router.Join(routerShutdownTimeout)
	}

	// Then drain the leases. Wait releases b.mu, which is what lets the
	// release funcs run.
	//
	// Bounded for exactly the reason the router join is. A leaseholder is in
	// the middle of a bus round trip, and Transport.Close is not required by
	// its contract to unblock a SendAndReceive already in flight — so an
	// unbounded wait here is a Close that can never return, on a mutex every
	// other method needs.
	opsDrained := b.ops.Wait(&b.mu, opsShutdownTimeout)
	if !opsDrained {
		b.log.Warn("phone operations did not finish within the shutdown window",
			"in_flight", b.ops.InFlight(), "timeout", opsShutdownTimeout)
	}

	b.session = nil

	// Only now, and only if every reader is provably gone. Leaking protected
	// memory is the safe failure here; freeing pages a live goroutine is
	// decrypting through is not.
	shutdownClean := routerJoined && opsDrained
	if b.ownedKey != nil {
		if shutdownClean {
			b.ownedKey.Destroy()
			b.ownedKey = nil
		} else {
			b.log.Warn("retaining the static key: shutdown could not confirm " +
				"that every reader has finished, so its pages may still be in use")
		}
	}

	b.log.Info("phone backend closed")

	// Reported even when the key is borrowed rather than owned — especially
	// then. A borrowed key is one this backend cannot retain on the owner's
	// behalf, so the owner is the only one who can decide not to free it, and
	// this return is the only way they learn there is still a reader.
	if !shutdownClean {
		return ErrShutdownIncomplete
	}
	return nil
}

// routerShutdownTimeout bounds how long Close waits for the message router's
// receive loop to exit. It only observes shutdown between messages, so an idle
// transport read will not notice; see MessageRouter.StopAndJoin.
const routerShutdownTimeout = 5 * time.Second

// sessionProbeTimeout bounds how long an operation waits for the phone to
// prove an unproven session. The user is waiting for the operation, and a
// phone that is there answers a ping without a prompt.
const sessionProbeTimeout = 3 * time.Second

// opsShutdownTimeout bounds how long Close waits for in-flight operations to
// release their session lease. It is longer than routerShutdownTimeout
// because a leaseholder is doing a phone round trip — a user tapping approve
// on a handset — where the router is only reading a socket.
//
// A var rather than a const so tests can exercise the timeout branch without
// spending the production window on it. Nothing else writes it.
var opsShutdownTimeout = 30 * time.Second

// credIDLogPrefixLen is the number of hex characters of a credential ID
// included in log records.
const credIDLogPrefixLen = 16

// shortCredID returns a log-safe prefix of a hex-encoded credential ID.
// Credential IDs shorter than credIDLogPrefixLen/2 bytes are returned whole
// rather than slicing out of range.
func shortCredID(credIDHex string) string {
	if len(credIDHex) > credIDLogPrefixLen {
		return credIDHex[:credIDLogPrefixLen]
	}
	return credIDHex
}

// isAlgorithmSupported checks if the algorithm is supported.
func (b *PhoneKeyBackend) isAlgorithmSupported(algorithm int) bool {
	switch algorithm {
	case pairingproto.COSEAlgES256, pairingproto.COSEAlgES384, pairingproto.COSEAlgES512:
		return true
	default:
		return false
	}
}

// IsConnected returns true if connected to a phone.
func (b *PhoneKeyBackend) IsConnected() bool {
	return b.connected.Load()
}

// ConnectedAddress returns the BLE address of the currently connected phone.
// This may differ from the configured DeviceAddress if Android rotated its RPA.
// Returns empty string if not connected, also while a connect still checks the
// identity of a phone, or if the transport does not support BLE addressing.
// Callers should use this to update their saved configuration if the address changed.
func (b *PhoneKeyBackend) ConnectedAddress() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.connected.Load() {
		return ""
	}
	if bleTransport, ok := asBLECapable(b.transport); ok {
		return bleTransport.ConnectedAddress()
	}
	return ""
}

// LocalStaticPublicKey returns the public key this side proved to the phone,
// or nil once the backend is closed. Before the first connection it is the key
// the handshake is going to prove.
//
// Read under b.mu because Close clears the session and destroys an owned key
// while holding the write side; an unsynchronized reader could otherwise call
// into a session whose protected pages are being freed.
func (b *PhoneKeyBackend) LocalStaticPublicKey() []byte {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.session == nil {
		return nil
	}
	if b.live.channel == nil {
		return b.session.LocalStaticPublicKey()
	}
	return b.live.channel.LocalKey()
}

// RemoteStaticPublicKey returns the public key the phone proved. Before the
// first connection it is the key the phone is expected to prove, nil if it has
// none; once the backend is closed it is nil. See LocalStaticPublicKey for the
// locking.
func (b *PhoneKeyBackend) RemoteStaticPublicKey() []byte {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.session == nil {
		return nil
	}
	if b.live.channel == nil {
		return b.session.RemoteStaticPublicKey()
	}
	return b.live.channel.PeerKey()
}

// GetDeviceInfo retrieves information about the connected phone.
func (b *PhoneKeyBackend) GetDeviceInfo(ctx context.Context) (*pairingproto.GetInfoResult, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}

	if err := b.ensureConnected(ctx); err != nil {
		return nil, err
	}

	req := pairingproto.NewRequest(pairingproto.MethodGetInfo, nil)

	resp, err := b.SendRequest(ctx, req)
	if err != nil {
		return nil, err
	}

	if resp.Error != nil {
		return nil, pairingproto.MapRPCError(resp.Error)
	}

	return pairingproto.DecodeResult[pairingproto.GetInfoResult](resp)
}

// Ping sends a ping to verify the connection is alive.
func (b *PhoneKeyBackend) Ping(ctx context.Context) error {
	if b.closed.Load() {
		return ErrBackendClosed
	}

	if !b.connected.Load() {
		return ErrNotConnected
	}

	req := pairingproto.NewRequest(pairingproto.MethodPing, nil)

	resp, err := b.SendRequest(ctx, req)
	if err != nil {
		return err
	}

	if resp.Error != nil {
		return pairingproto.MapRPCError(resp.Error)
	}

	result, err := pairingproto.DecodeResult[pairingproto.PingResult](resp)
	if err != nil {
		return ErrInvalidResponse
	}

	if !result.Pong {
		return ErrProtocolError
	}

	return nil
}

// SendPairingConfirm sends a pairing confirmation request to the phone.
// This should be called after the Noise handshake completes during pairing.
// The phone will prompt the user to confirm the pairing. If the user rejects,
// ErrPairingRejected is returned.
func (b *PhoneKeyBackend) SendPairingConfirm(ctx context.Context, deviceName string) (*pairingproto.PairingConfirmResult, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if !b.connected.Load() {
		return nil, ErrNotConnected
	}

	publicKeyHex := hex.EncodeToString(b.LocalStaticPublicKey())

	req := pairingproto.NewRequest(pairingproto.MethodPairingConfirm, &pairingproto.PairingConfirmParams{
		DeviceName:   deviceName,
		PublicKeyHex: publicKeyHex,
	})

	resp, err := b.SendRequest(ctx, req)
	if err != nil {
		return nil, err
	}

	if resp.Error != nil {
		// Log pairing denied
		if b.auditLogger != nil {
			if auditErr := b.auditLogger.LogConnectionEvent(
				audit.OpPairingDenied,
				b.cfg.DeviceAddress,
				b.cfg.DeviceName,
				map[string]any{
					"reason": resp.Error.Message,
				},
			); auditErr != nil {
				return nil, auditErr
			}
		}
		return nil, pairingproto.MapRPCError(resp.Error)
	}

	result, err := pairingproto.DecodeResult[pairingproto.PairingConfirmResult](resp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	if !result.Confirmed {
		// Log pairing denied
		if b.auditLogger != nil {
			if auditErr := b.auditLogger.LogConnectionEvent(
				audit.OpPairingDenied,
				b.cfg.DeviceAddress,
				b.cfg.DeviceName,
				map[string]any{
					"reason": "user rejected",
				},
			); auditErr != nil {
				return nil, auditErr
			}
		}
		return nil, ErrPairingRejected
	}

	// Log pairing approved
	if b.auditLogger != nil {
		if auditErr := b.auditLogger.LogConnectionEvent(
			audit.OpPairingApproved,
			b.cfg.DeviceAddress,
			result.DeviceName,
			nil,
		); auditErr != nil {
			return nil, auditErr
		}
	}

	return result, nil
}

// ListFido2Credentials lists shareable FIDO2 credentials on the phone for a
// given relying party. This enables credential discovery for cross-device
// authentication flows where the laptop needs to know which credentials
// are available on the phone for a specific relying party.
func (b *PhoneKeyBackend) ListFido2Credentials(ctx context.Context, rpID string) ([]pairingproto.Fido2CredentialInfo, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if rpID == "" {
		return nil, ErrInvalidRpID
	}

	if err := b.ensureConnected(ctx); err != nil {
		return nil, err
	}

	req := pairingproto.NewRequest(pairingproto.MethodLocalListFido2Credentials, &pairingproto.LocalListFido2CredentialsParams{
		RpID: rpID,
	})

	resp, err := b.SendRequest(ctx, req)
	if err != nil {
		b.log.Error("ListFido2Credentials: request failed", "rp_id", rpID, "error", err)
		return nil, err
	}

	if resp.Error != nil {
		b.log.Error("ListFido2Credentials: phone returned error",
			"rp_id", rpID,
			"error_code", resp.Error.Code,
			"error_message", resp.Error.Message)
		return nil, pairingproto.MapRPCError(resp.Error)
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalListFido2CredentialsResult](resp)
	if err != nil {
		b.log.Error("ListFido2Credentials: failed to decode result", "error", err)
		return nil, ErrInvalidResponse
	}

	b.log.Debug("ListFido2Credentials: completed",
		"rp_id", rpID,
		"credential_count", len(result.Credentials))
	return result.Credentials, nil
}

// SignFido2Assertion signs a FIDO2 assertion using a credential on the phone.
// This is used for cross-device authentication flows where the phone acts as
// a FIDO2 authenticator for the laptop. The phone will prompt for biometric
// verification before signing.
func (b *PhoneKeyBackend) SignFido2Assertion(ctx context.Context, params *pairingproto.LocalSignFido2AssertionParams) (*pairingproto.LocalSignFido2AssertionResult, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if params == nil {
		return nil, ErrInvalidCredentialID
	}
	if len(params.CredentialID) == 0 {
		return nil, ErrInvalidCredentialID
	}
	if len(params.ClientDataHash) == 0 {
		return nil, ErrInvalidClientDataHash
	}
	if params.RpID == "" {
		return nil, ErrInvalidRpID
	}

	if err := b.ensureConnected(ctx); err != nil {
		return nil, err
	}

	credIDHex := hex.EncodeToString(params.CredentialID)

	req := pairingproto.NewRequest(pairingproto.MethodLocalSignFido2Assertion, params)

	b.log.Debug("SignFido2Assertion: sending request to phone",
		"credential_id", credIDHex,
		"rp_id", params.RpID)

	resp, err := b.SendRequest(ctx, req)
	if err != nil {
		b.log.Error("SignFido2Assertion: request failed",
			"credential_id", credIDHex,
			"error", err)
		return nil, err
	}

	if resp.Error != nil {
		b.log.Error("SignFido2Assertion: phone returned error",
			"credential_id", credIDHex,
			"error_code", resp.Error.Code,
			"error_message", resp.Error.Message)
		return nil, pairingproto.MapRPCError(resp.Error)
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalSignFido2AssertionResult](resp)
	if err != nil {
		b.log.Error("SignFido2Assertion: failed to decode result", "error", err)
		return nil, ErrInvalidResponse
	}

	b.log.Debug("SignFido2Assertion: completed",
		"credential_id", credIDHex,
		"rp_id", params.RpID,
		"sign_count", result.SignCount)
	return result, nil
}

// Notifier returns the configured notifier, or nil if none is set.
func (b *PhoneKeyBackend) Notifier() notify.Notifier {
	return b.notifier
}

// Ensure PhoneKeyBackend implements FIDO2KeyBackend.
var (
	_ keybackend.FIDO2KeyBackend = (*PhoneKeyBackend)(nil)
	_ keybackend.UserVerifier    = (*PhoneKeyBackend)(nil)
)
