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

package tcgwiretest

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeResponse_ExactMembers(t *testing.T) {
	ok, err := DecodeResponse([]byte(`{"jsonrpc":"2.0","id":3,"generation":9,"result":{"stored":true}}`))
	require.NoError(t, err)
	assert.Equal(t, uint64(3), ok.ID)
	assert.Equal(t, uint64(9), ok.Generation)
	assert.JSONEq(t, `{"stored":true}`, string(ok.Result))
	assert.Nil(t, ok.Error)

	refused, err := DecodeResponse([]byte(`{"jsonrpc":"2.0","id":3,"generation":9,"error":{"code":-32009,"message":"m"}}`))
	require.NoError(t, err)
	require.NotNil(t, refused.Error)
	assert.Equal(t, -32009, refused.Error.Code)
	assert.Equal(t, "m", refused.Error.Message)
	assert.JSONEq(t, `{"code":-32009,"message":"m"}`, string(refused.RawError))

	for name, reply := range map[string]string{
		"no jsonrpc":          `{"id":3,"generation":9,"result":{}}`,
		"jsonrpc 1.0":         `{"jsonrpc":"1.0","id":3,"generation":9,"result":{}}`,
		"capitalized JSONRPC": `{"JSONRPC":"2.0","id":3,"generation":9,"result":{}}`,
		"capitalized ID":      `{"jsonrpc":"2.0","ID":3,"generation":9,"result":{}}`,
		"capitalized Gen":     `{"jsonrpc":"2.0","id":3,"Generation":9,"result":{}}`,
		"capitalized Result":  `{"jsonrpc":"2.0","id":3,"generation":9,"Result":{}}`,
		"capitalized Error":   `{"jsonrpc":"2.0","id":3,"generation":9,"Error":{"code":1,"message":"m"}}`,
		"capitalized Code":    `{"jsonrpc":"2.0","id":3,"generation":9,"error":{"Code":1,"message":"m"}}`,
		"capitalized Message": `{"jsonrpc":"2.0","id":3,"generation":9,"error":{"code":1,"Message":"m"}}`,
		"result and error":    `{"jsonrpc":"2.0","id":3,"generation":9,"result":{},"error":{"code":1,"message":"m"}}`,
		"neither":             `{"jsonrpc":"2.0","id":3,"generation":9}`,
		"null jsonrpc":        `{"jsonrpc":null,"id":3,"generation":9,"result":{}}`,
		"null id":             `{"jsonrpc":"2.0","id":null,"generation":9,"result":{}}`,
		"null generation":     `{"jsonrpc":"2.0","id":3,"generation":null,"result":{}}`,
		"null error":          `{"jsonrpc":"2.0","id":3,"generation":9,"error":null}`,
		"null code":           `{"jsonrpc":"2.0","id":3,"generation":9,"error":{"code":null,"message":"m"}}`,
		"null message":        `{"jsonrpc":"2.0","id":3,"generation":9,"error":{"code":-32009,"message":null}}`,
		"spaced null message": `{"jsonrpc":"2.0","id":3,"generation":9,"error":{"code":-32009,"message": null }}`,
	} {
		_, err := DecodeResponse([]byte(reply))
		assert.Error(t, err, "%s: the handset must not read %s", name, reply)
	}
}

func TestDecodeRequest_ExactMembers(t *testing.T) {
	req, err := DecodeRequest([]byte(`{"jsonrpc":"2.0","id":1,"generation":4,"method":"pairing.confirm","params":{"a":1}}`))
	require.NoError(t, err)
	assert.Equal(t, uint64(1), req.ID)
	assert.Equal(t, uint64(4), req.Generation)
	assert.Equal(t, "pairing.confirm", req.Method)
	assert.JSONEq(t, `{"a":1}`, string(req.Params))

	for name, request := range map[string]string{
		"no jsonrpc":         `{"id":1,"method":"m"}`,
		"capitalized Method": `{"jsonrpc":"2.0","id":1,"Method":"m"}`,
		"capitalized ID":     `{"jsonrpc":"2.0","ID":1,"method":"m"}`,
		"null jsonrpc":       `{"jsonrpc":null,"id":1,"method":"m"}`,
		"null id":            `{"jsonrpc":"2.0","id":null,"method":"m"}`,
		"null method":        `{"jsonrpc":"2.0","id":1,"method":null}`,
		"null generation":    `{"jsonrpc":"2.0","id":1,"generation":null,"method":"m"}`,
	} {
		_, err := DecodeRequest([]byte(request))
		assert.Error(t, err, "%s: the handset must not read %s", name, request)
	}
}
