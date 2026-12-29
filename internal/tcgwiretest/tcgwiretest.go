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

// Package tcgwiretest is the xkey-android handset's own JSON-RPC 2.0
// envelope, for xKey's TCG enrollment interop tests. It is written from the
// wire format the handset uses, and deliberately not from the desktop's
// pairingproto.Request and pairingproto.Response: a field the desktop renamed
// on both sides of its own codec would still round-trip through those, but no
// longer reach the handset.
//
// Go's struct decoder matches field names without regard to case, so the
// decoders here never decode an envelope into a struct: they read each member
// under its exact wire name, as a handset looking the names up does.
package tcgwiretest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

// JSONRPC is the only envelope version the handset accepts.
const JSONRPC = "2.0"

// Request is a request as the handset writes and reads it.
type Request struct {
	JSONRPC    string          `json:"jsonrpc"`
	ID         uint64          `json:"id"`
	Generation uint64          `json:"generation"`
	Method     string          `json:"method"`
	Params     json.RawMessage `json:"params,omitempty"`
}

// Response is a response as the handset writes and reads it.
type Response struct {
	JSONRPC    string          `json:"jsonrpc"`
	ID         uint64          `json:"id"`
	Generation uint64          `json:"generation"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      *Error          `json:"error,omitempty"`

	// RawError is the error object as it was on the wire. It is set only by
	// DecodeResponse.
	RawError json.RawMessage `json:"-"`
}

// Error is a JSON-RPC error object as the handset reads it.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// members splits one envelope into its members and requires its version to
// be JSON-RPC 2.0.
func members(plaintext []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(plaintext, &m); err != nil {
		return nil, err
	}
	var version string
	if err := member(m, "jsonrpc", &version); err != nil {
		return nil, err
	}
	if version != JSONRPC {
		return nil, fmt.Errorf("envelope jsonrpc is %q, want %q", version, JSONRPC)
	}
	return m, nil
}

// member decodes the member of a JSON object named exactly name, which must
// be present and not null. Go's decoder leaves a string or integer unchanged
// when it reads null, so a null member would otherwise pass as its zero
// value; the handset requires a value of the member's type.
func member(m map[string]json.RawMessage, name string, into any) error {
	raw, ok := m[name]
	if !ok {
		return fmt.Errorf("no %q member among %v", name, keys(m))
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return fmt.Errorf("member %q is null", name)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("member %q: %w", name, err)
	}
	return nil
}

func keys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// DecodeRequest reads a request the desktop sent the handset: id and method
// are required, generation and params optional.
func DecodeRequest(plaintext []byte) (*Request, error) {
	m, err := members(plaintext)
	if err != nil {
		return nil, err
	}
	req := &Request{JSONRPC: JSONRPC}
	if err := member(m, "id", &req.ID); err != nil {
		return nil, err
	}
	if err := member(m, "method", &req.Method); err != nil {
		return nil, err
	}
	if _, ok := m["generation"]; ok {
		if err := member(m, "generation", &req.Generation); err != nil {
			return nil, err
		}
	}
	req.Params = m["params"]
	return req, nil
}

// DecodeResponse reads a response the desktop sent the handset, member by
// member under the exact names the handset looks up: jsonrpc "2.0", id,
// generation, and exactly one of result and error, whose error object must
// carry code and message.
func DecodeResponse(plaintext []byte) (*Response, error) {
	m, err := members(plaintext)
	if err != nil {
		return nil, err
	}
	resp := &Response{JSONRPC: JSONRPC}
	if err := member(m, "id", &resp.ID); err != nil {
		return nil, err
	}
	if err := member(m, "generation", &resp.Generation); err != nil {
		return nil, err
	}
	result, hasResult := m["result"]
	rawError, hasError := m["error"]
	if hasResult == hasError {
		return nil, fmt.Errorf("a response must carry exactly one of \"result\" and \"error\", got %v", keys(m))
	}
	if hasResult {
		resp.Result = result
		return resp, nil
	}
	var em map[string]json.RawMessage
	if err := json.Unmarshal(rawError, &em); err != nil {
		return nil, fmt.Errorf("member \"error\": %w", err)
	}
	resp.Error = &Error{}
	if err := member(em, "code", &resp.Error.Code); err != nil {
		return nil, fmt.Errorf("error object: %w", err)
	}
	if err := member(em, "message", &resp.Error.Message); err != nil {
		return nil, fmt.Errorf("error object: %w", err)
	}
	resp.Error.Data = em["data"]
	resp.RawError = rawError
	return resp, nil
}
