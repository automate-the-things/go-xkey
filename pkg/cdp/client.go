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

// Package cdp provides a minimal Chrome DevTools Protocol client for the
// WebAuthn domain. It connects to a running Chrome instance over its
// debugging WebSocket and manages virtual authenticators for FIDO2 testing.
package cdp

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// EventHandler is invoked for unsolicited CDP events (messages without an id).
// The method is the fully-qualified CDP event name (e.g.
// "WebAuthn.credentialAdded") and params is the raw JSON of the event's
// params object. Handlers run on the read loop goroutine and must not block.
type EventHandler func(method string, params json.RawMessage)

// callTimeout bounds each exchange with Chrome: connecting to it, one CDP
// call, and the teardown of a bridge. A Chrome that does not answer within it
// is treated as not answering at all.
const callTimeout = 10 * time.Second

// Client connects to Chrome's debugging WebSocket and controls the WebAuthn domain.
type Client struct {
	conn         *websocket.Conn
	nextID       atomic.Int64
	logger       *slog.Logger
	mu           sync.Mutex
	pending      map[int64]chan rawResponse
	done         chan struct{}
	eventMu      sync.Mutex
	eventHandler EventHandler

	// eventOver is closed when the latest call of an event handler returns.
	// It is nil before the first one, and guarded by eventMu like the handler.
	eventOver chan struct{}

	// writeTurn holds one value while a call writes: the connection supports
	// only one writer of messages at a time. It is a channel and not a mutex so
	// that the wait for the turn can end with the context of the call.
	writeTurn chan struct{}

	// closeOnce makes only the first disconnect act on the connection.
	closeOnce sync.Once

	// timeout replaces callTimeout in tests. Zero means callTimeout.
	timeout time.Duration
}

// limit is the time one exchange with Chrome may take.
func (c *Client) limit() time.Duration {
	if c.timeout > 0 {
		return c.timeout
	}
	return callTimeout
}

// OnEvent registers a handler for unsolicited CDP events. Passing nil clears
// the handler. Only one handler may be registered at a time; the most recent
// registration wins.
func (c *Client) OnEvent(handler EventHandler) {
	c.eventMu.Lock()
	c.eventHandler = handler
	c.eventMu.Unlock()
}

// rawResponse holds the CDP response payload or an error from the protocol.
type rawResponse struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  *protocolError  `json:"error,omitempty"`
}

// protocolError represents a CDP protocol-level error.
type protocolError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// cdpRequest is the wire format for a CDP JSON-RPC-style request.
type cdpRequest struct {
	ID     int64       `json:"id"`
	Method string      `json:"method"`
	Params interface{} `json:"params,omitempty"`
}

// cdpResponse is the wire format for a CDP JSON-RPC-style response. It also
// carries the method/params fields used by unsolicited CDP events, which have
// no id.
type cdpResponse struct {
	ID     int64           `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *protocolError  `json:"error,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
}

// pageTarget is a single entry from Chrome's /json endpoint listing open tabs.
type pageTarget struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	Title                string `json:"title"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

// AuthenticatorOptions configures a CDP virtual authenticator.
type AuthenticatorOptions struct {
	Protocol                    string `json:"protocol"`
	Transport                   string `json:"transport"`
	HasResidentKey              bool   `json:"hasResidentKey"`
	HasUserVerification         bool   `json:"hasUserVerification"`
	IsUserVerified              bool   `json:"isUserVerified"`
	AutomaticPresenceSimulation bool   `json:"automaticPresenceSimulation"`
}

// Credential matches the CDP WebAuthn.Credential type for adding
// pre-existing credentials to a virtual authenticator.
//
// PrivateKey is the standard-base64 PKCS#8 key as SecretBytes, which encodes as
// the same JSON string the field held before; its owner calls Wipe.
type Credential struct {
	CredentialID         string           `json:"credentialId"`
	IsResidentCredential bool             `json:"isResidentCredential"`
	RpID                 string           `json:"rpId"`
	PrivateKey           xkms.SecretBytes `json:"privateKey"`
	UserHandle           string           `json:"userHandle,omitempty"`
	SignCount            int64            `json:"signCount"`
}

// Wipe zeroes the private key the credential carries.
func (c *Credential) Wipe() { c.PrivateKey.Wipe() }

// addAuthenticatorResult holds the authenticatorId returned by
// WebAuthn.addVirtualAuthenticator.
type addAuthenticatorResult struct {
	AuthenticatorID string `json:"authenticatorId"`
}

// NewClient connects to Chrome's debugging port, discovers the WebSocket
// URL via /json/version, and establishes a persistent WebSocket connection.
// It fails when Chrome has not answered within callTimeout.
func NewClient(host string, port int, logger *slog.Logger) (*Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	return newClient(ctx, host, port, logger)
}

// newClient is NewClient within the limit of ctx, which ends with the
// connection's setup and does not bound the connection itself.
func newClient(ctx context.Context, host string, port int, logger *slog.Logger) (*Client, error) {
	if fips140.Enforced() {
		return nil, ErrCDPFIPSUnsupported
	}

	wsURL, err := discoverWebSocketURL(ctx, host, port)
	if err != nil {
		return nil, err
	}

	logger.Info("connecting to Chrome DevTools", slog.String("url", wsURL))

	dialer := websocket.DefaultDialer
	conn, _, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCDPConnectionFailed, Cause: err}
	}

	c := clientOn(conn, logger)

	go c.readLoop()

	return c, nil
}

// clientOn returns a Client on conn. The caller starts its read loop.
func clientOn(conn *websocket.Conn, logger *slog.Logger) *Client {
	return &Client{
		conn:      conn,
		logger:    logger,
		pending:   make(map[int64]chan rawResponse),
		done:      make(chan struct{}),
		writeTurn: make(chan struct{}, 1),
	}
}

// discoverWebSocketURL discovers a page-level DevTools WebSocket URL from
// Chrome's /json endpoint. The WebAuthn domain is only available on page
// targets, not the browser-level target returned by /json/version.
// If no page targets exist, a new blank tab is created via PUT /json/new.
func discoverWebSocketURL(ctx context.Context, host string, port int) (string, error) {
	baseURL := fmt.Sprintf("http://%s:%d", host, port)

	// Try to find an existing page target.
	wsURL, err := findPageTarget(ctx, baseURL)
	if err == nil {
		return wsURL, nil
	}

	// No page targets found — create a blank tab.
	wsURL, err = createBlankTarget(ctx, baseURL)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPWebSocketURLNotFound,
			Cause: &WrappedError{Msg: "no page targets and failed to create one", Err: err}}
	}

	return wsURL, nil
}

// findPageTarget queries /json for the first available page target.
func findPageTarget(ctx context.Context, baseURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/json", nil)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPRequestFailed, Cause: err}
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPVersionFetchFailed, Cause: err}
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPVersionFetchFailed, Cause: err}
	}

	var targets []pageTarget
	if err := json.Unmarshal(body, &targets); err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPResponseParseFailed, Cause: err}
	}

	for i := range targets {
		if targets[i].Type == "page" && targets[i].WebSocketDebuggerURL != "" {
			return targets[i].WebSocketDebuggerURL, nil
		}
	}

	return "", ErrCDPWebSocketURLNotFound
}

// createBlankTarget creates a new blank tab via PUT /json/new and returns
// its page-level WebSocket URL.
func createBlankTarget(ctx context.Context, baseURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, baseURL+"/json/new?about:blank", nil)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPRequestFailed, Cause: err}
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPVersionFetchFailed, Cause: err}
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPVersionFetchFailed, Cause: err}
	}

	var target pageTarget
	if err := json.Unmarshal(body, &target); err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPResponseParseFailed, Cause: err}
	}

	if target.WebSocketDebuggerURL == "" {
		return "", ErrCDPWebSocketURLNotFound
	}

	return target.WebSocketDebuggerURL, nil
}

// readLoop reads CDP responses from the WebSocket and dispatches them to
// waiting callers via the pending channel map.
func (c *Client) readLoop() {
	defer close(c.done)

	for {
		_, message, err := c.conn.ReadMessage()
		if err != nil {
			c.logger.Debug("CDP read loop exiting", slog.String("reason", err.Error()))
			return
		}

		var resp cdpResponse
		if err := json.Unmarshal(message, &resp); err != nil {
			c.logger.Warn("CDP unparseable message", slog.String("error", err.Error()))
			continue
		}

		// Events have no id but carry a method name. Dispatch them to the
		// registered event handler (if any) and continue.
		if resp.ID == 0 && resp.Method != "" {
			c.dispatchEvent(resp.Method, resp.Params)
			continue
		}

		// Drop empty/keepalive messages with neither id nor payload.
		if resp.ID == 0 && resp.Result == nil && resp.Error == nil {
			continue
		}

		c.mu.Lock()
		ch, ok := c.pending[resp.ID]
		if ok {
			delete(c.pending, resp.ID)
		}
		c.mu.Unlock()

		if ok {
			ch <- rawResponse{
				Result: resp.Result,
				Error:  resp.Error,
			}
		}
	}
}

// dispatchEvent forwards an unsolicited CDP event to the registered handler.
func (c *Client) dispatchEvent(method string, params json.RawMessage) {
	c.eventMu.Lock()
	handler := c.eventHandler
	var over chan struct{}
	if handler != nil {
		over = make(chan struct{})
		c.eventOver = over
	}
	c.eventMu.Unlock()

	if handler == nil {
		c.logger.Debug("CDP event dropped (no handler)", slog.String("method", method))
		return
	}

	// eventMu is free during the call: a slow handler blocks only the read loop.
	defer close(over)
	handler(method, params)
}

// detachHandler clears the event handler, after which no new call of it
// starts. The returned channel closes when the call under way returns; it is
// nil when there was none.
func (c *Client) detachHandler() <-chan struct{} {
	c.eventMu.Lock()
	defer c.eventMu.Unlock()
	c.eventHandler = nil
	return c.eventOver
}

// send dispatches a CDP method call and waits for the corresponding response.
// It ends when ctx does, and at the latest after the client's limit.
func (c *Client) send(ctx context.Context, method string, params interface{}) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, c.limit())
	defer cancel()

	id := c.nextID.Add(1)

	req := cdpRequest{
		ID:     id,
		Method: method,
		Params: params,
	}

	data, err := json.Marshal(req)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCDPRequestFailed, Cause: err}
	}

	ch := make(chan rawResponse, 1)

	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()

	c.logger.Debug("CDP send", slog.String("method", method), slog.Int64("id", id))

	if err := c.write(ctx, data); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, err
	}

	select {
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return nil, &SentinelCauseError{Sentinel: ErrCDPRequestTimeout, Cause: ctx.Err()}
	case resp, ok := <-ch:
		if !ok {
			// Close gave up on this call: there is no answer.
			return nil, ErrCDPConnectionFailed
		}
		if resp.Error != nil {
			return nil, &DetailError{Err: ErrCDPProtocolError, Detail: fmt.Sprintf(": code=%d message=%s", resp.Error.Code, resp.Error.Message)}
		}
		return resp.Result, nil
	case <-c.done:
		return nil, ErrCDPConnectionFailed
	}
}

// write sends one message. It waits for its turn behind the writes of other
// calls, and then for the connection, no longer than ctx allows, also when ctx
// is cancelled meanwhile. A call whose time is up before its turn comes writes
// nothing and leaves the connection usable: only a write that times out or is
// interrupted makes it unusable.
func (c *Client) write(ctx context.Context, data []byte) error {
	select {
	case c.writeTurn <- struct{}{}:
		defer func() { <-c.writeTurn }()
	case <-ctx.Done():
		return &SentinelCauseError{Sentinel: ErrCDPRequestTimeout, Cause: ctx.Err()}
	}

	// The turn can come at the moment ctx ends.
	if err := ctx.Err(); err != nil {
		return &SentinelCauseError{Sentinel: ErrCDPRequestTimeout, Cause: err}
	}
	deadline, _ := ctx.Deadline()
	if err := c.conn.SetWriteDeadline(deadline); err != nil {
		return &SentinelCauseError{Sentinel: ErrCDPWriteFailed, Cause: err}
	}

	endInterrupt := c.interruptWrite(ctx)
	err := c.conn.WriteMessage(websocket.TextMessage, data)
	endInterrupt()

	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return &SentinelCauseError{Sentinel: ErrCDPRequestTimeout, Cause: context.Canceled}
		}
		return &SentinelCauseError{Sentinel: ErrCDPWriteFailed, Cause: err}
	}
	return nil
}

// interruptWrite ends the write that follows when ctx is cancelled, by moving
// the deadline of the socket to now. It first gives the write a moment to
// finish, because an interrupted write leaves the connection unusable, and it
// repeats the move because the write may set its own deadline after it. The
// caller has the write turn and calls the returned function after the write.
func (c *Client) interruptWrite(ctx context.Context) func() {
	written := make(chan struct{})
	over := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(over)
		ticker := time.NewTicker(max(c.limit()/100, time.Millisecond))
		defer ticker.Stop()
		for {
			select {
			case <-written:
				return
			case <-ticker.C:
				if err := c.conn.NetConn().SetWriteDeadline(time.Now()); err != nil {
					c.logger.Debug("CDP write interrupt failed", slog.String("error", err.Error()))
					return
				}
			}
		}
	})
	return func() {
		close(written)
		if !stop() {
			// The next write must not meet a deadline moved for this one.
			<-over
		}
	}
}

// Enable activates the WebAuthn domain in Chrome DevTools.
func (c *Client) Enable(ctx context.Context) error {
	type enableParams struct {
		EnableUI bool `json:"enableUI"`
	}
	_, err := c.send(ctx, "WebAuthn.enable", &enableParams{EnableUI: false})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrCDPEnableFailed, Cause: err}
	}
	return nil
}

// AddVirtualAuthenticator creates a virtual authenticator with the given
// options and returns its authenticator ID.
func (c *Client) AddVirtualAuthenticator(ctx context.Context, opts *AuthenticatorOptions) (string, error) {
	type addParams struct {
		Options *AuthenticatorOptions `json:"options"`
	}

	result, err := c.send(ctx, "WebAuthn.addVirtualAuthenticator", &addParams{Options: opts})
	if err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPAuthenticatorFailed, Cause: err}
	}

	var parsed addAuthenticatorResult
	if err := json.Unmarshal(result, &parsed); err != nil {
		return "", &SentinelCauseError{Sentinel: ErrCDPResponseParseFailed, Cause: err}
	}

	c.logger.Info("virtual authenticator created",
		slog.String("authenticatorId", parsed.AuthenticatorID),
		slog.String("protocol", opts.Protocol),
		slog.String("transport", opts.Transport))

	return parsed.AuthenticatorID, nil
}

// AddCredential registers a credential with the specified virtual authenticator.
func (c *Client) AddCredential(ctx context.Context, authenticatorID string, cred *Credential) error {
	type addCredParams struct {
		AuthenticatorID string      `json:"authenticatorId"`
		Credential      *Credential `json:"credential"`
	}

	_, err := c.send(ctx, "WebAuthn.addCredential", &addCredParams{
		AuthenticatorID: authenticatorID,
		Credential:      cred,
	})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrCDPCredentialFailed, Cause: err}
	}

	c.logger.Debug("credential added",
		slog.String("authenticatorId", authenticatorID),
		slog.String("credentialId", cred.CredentialID),
		slog.String("rpId", cred.RpID))

	return nil
}

// GetCredentials returns all credentials currently registered with the
// specified virtual authenticator. This is used as a shutdown-time sweep to
// complement event-driven capture.
func (c *Client) GetCredentials(ctx context.Context, authenticatorID string) ([]Credential, error) {
	type getParams struct {
		AuthenticatorID string `json:"authenticatorId"`
	}

	result, err := c.send(ctx, "WebAuthn.getCredentials", &getParams{
		AuthenticatorID: authenticatorID,
	})
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCDPGetCredentialsFailed, Cause: err}
	}

	var parsed struct {
		Credentials []Credential `json:"credentials"`
	}
	if err := json.Unmarshal(result, &parsed); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCDPResponseParseFailed, Cause: err}
	}

	return parsed.Credentials, nil
}

// RemoveVirtualAuthenticator removes a previously created virtual authenticator.
func (c *Client) RemoveVirtualAuthenticator(ctx context.Context, authenticatorID string) error {
	type removeParams struct {
		AuthenticatorID string `json:"authenticatorId"`
	}

	_, err := c.send(ctx, "WebAuthn.removeVirtualAuthenticator", &removeParams{
		AuthenticatorID: authenticatorID,
	})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrCDPRemoveFailed, Cause: err}
	}

	c.logger.Info("virtual authenticator removed",
		slog.String("authenticatorId", authenticatorID))

	return nil
}

// Disable deactivates the WebAuthn domain in Chrome DevTools.
func (c *Client) Disable(ctx context.Context) error {
	_, err := c.send(ctx, "WebAuthn.disable", nil)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrCDPDisableFailed, Cause: err}
	}
	return nil
}

// disconnect says goodbye to Chrome, waiting for that no longer than until
// deadline, and closes the connection, which ends the read loop. Only the first
// call does anything.
func (c *Client) disconnect(deadline time.Time) error {
	var closeErr error
	c.closeOnce.Do(func() {
		// A control message may be written while a call is writing its own.
		err := c.conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			deadline,
		)
		if err != nil {
			c.logger.Warn("CDP close write failed", slog.String("error", err.Error()))
		}
		closeErr = c.conn.Close()
	})
	return closeErr
}

// Close gracefully shuts down the WebSocket connection and stops the read loop.
// It waits no longer than the client's limit, and returns an error when the
// read loop is not over by then because an event handler has not returned. A
// further Close only waits for the read loop.
func (c *Client) Close() error {
	limit := c.limit()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()

	// A peer that stops reading leaves the read loop half of the time to end.
	closeErr := c.disconnect(time.Now().Add(limit / 2))

	var loopErr error
	select {
	case <-c.done:
	case <-ctx.Done():
		loopErr = &SentinelCauseError{Sentinel: ErrCDPRequestTimeout,
			Cause: &WrappedError{Msg: "an event handler is still running", Err: ctx.Err()}}
	}

	// Drain any remaining pending requests.
	c.mu.Lock()
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	c.mu.Unlock()

	if closeErr != nil {
		closeErr = &SentinelCauseError{Sentinel: ErrCDPConnectionFailed, Cause: closeErr}
	}
	return errors.Join(closeErr, loopErr)
}

// MarshalRequest serializes a CDP request to JSON. Exported for testing
// request wire format without a live connection.
func MarshalRequest(method string, params interface{}) ([]byte, error) {
	req := cdpRequest{
		ID:     1,
		Method: method,
		Params: params,
	}
	return json.Marshal(req)
}

// UnmarshalResponse deserializes a CDP response from JSON. Exported for
// testing response parsing without a live connection.
func UnmarshalResponse(data []byte) (*cdpResponse, error) {
	var resp cdpResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrCDPResponseParseFailed, Cause: err}
	}
	return &resp, nil
}
