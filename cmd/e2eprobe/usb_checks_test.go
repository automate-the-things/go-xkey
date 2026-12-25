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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// passwordStatus and sealStatus are complete answers to the two methods.
func passwordStatus() map[string]interface{} {
	return map[string]interface{}{
		"access_mode": "pin", "is_locked": false, "barrier_sealed": false,
		"auto_unsealed": true, "password_count": 3,
	}
}

func sealStatus() map[string]interface{} {
	return map[string]interface{}{
		"available": true, "sealer_id": "strongbox", "secret_count": 1, "secret_names": []string{"barrier"},
	}
}

// withField is answer with one field set to value.
func withField(answer map[string]interface{}, name string, value interface{}) map[string]interface{} {
	out := maps.Clone(answer)
	out[name] = value
	return out
}

// withoutField is answer with one field left out.
func withoutField(answer map[string]interface{}, name string) map[string]interface{} {
	out := maps.Clone(answer)
	delete(out, name)
	return out
}

// answering is a handler that always returns result.
func answering(result interface{}) phoneHandler {
	return func(map[string]interface{}) (interface{}, error) { return result, nil }
}

// withStoreStatus makes ph answer both store status methods.
func withStoreStatus(ph *phone) *phone {
	ph.handlers["PasswordStoreStatus"] = answering(passwordStatus())
	ph.handlers["SealStoreStatus"] = answering(sealStatus())
	return ph
}

// runUSBStoreFamily runs the family against ph and returns its two steps.
func runUSBStoreFamily(t *testing.T, ph *phone) (password, seal step) {
	t.Helper()
	p := ph.prober()
	usbStoreFamily(p)
	require.Equal(t, []string{"PasswordStoreStatus", "SealStoreStatus"}, ph.calls)
	require.Len(t, p.steps, 2)
	assert.Equal(t, "PasswordStoreStatus", p.steps[0].name)
	assert.Equal(t, "SealStoreStatus", p.steps[1].name)
	for _, s := range p.steps {
		assert.True(t, s.required, "%s must be a required step", s.name)
	}
	return p.steps[0], p.steps[1]
}

// The checks are of the methods: a complete answer passes whatever state the
// store is in.
func TestUSBStoreFamily_PassesOnBothStatusAnswers(t *testing.T) {
	locked := map[string]interface{}{
		"access_mode": "", "is_locked": true, "barrier_sealed": true, "auto_unsealed": false, "password_count": 0,
	}
	cases := []struct {
		name           string
		password, seal map[string]interface{}
	}{
		{"stores in use", passwordStatus(), sealStatus()},
		{"locked and unavailable", locked, map[string]interface{}{"available": false, "secret_count": 0}},
		{"no secret names", passwordStatus(), withoutField(sealStatus(), "secret_names")},
		{"empty secret names", passwordStatus(), withField(sealStatus(), "secret_names", []string{})},
		{"null secret names", passwordStatus(), withField(sealStatus(), "secret_names", nil)},
		{"secret names under another spelling", passwordStatus(), withField(withoutField(sealStatus(), "secret_names"), "Secret_Names", []string{"barrier"})},
		{"a field the phone adds", withField(passwordStatus(), "extra", 1), withField(sealStatus(), "extra", 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ph := newPhone(t)
			ph.handlers["PasswordStoreStatus"] = answering(tc.password)
			ph.handlers["SealStoreStatus"] = answering(tc.seal)
			password, seal := runUSBStoreFamily(t, ph)
			assert.True(t, password.ok, password.detail)
			assert.True(t, seal.ok, seal.detail)
		})
	}
}

// Each deviant answer fails its own step, and only that one.
func TestUSBStoreFamily_FailsOnADeviantAnswer(t *testing.T) {
	type deviation struct {
		name    string
		handler phoneHandler // nil: the phone does not know the method
		detail  string
	}
	methods := []struct {
		method   string
		answer   map[string]interface{}
		required []string
		counter  string
	}{
		{"PasswordStoreStatus", passwordStatus(),
			[]string{"access_mode", "is_locked", "barrier_sealed", "auto_unsealed", "password_count"}, "password_count"},
		{"SealStoreStatus", sealStatus(), []string{"available", "secret_count"}, "secret_count"},
	}
	for _, m := range methods {
		deviations := []deviation{
			{"unknown method", nil, "method not found"},
			{"rpc error", func(map[string]interface{}) (interface{}, error) {
				return nil, rpcError(-32000, "store is locked")
			}, "store is locked"},
			{"empty answer", answering(map[string]interface{}{}), m.required[0]},
			{"null answer", answering(nil), m.required[0]},
			{"wrong type", answering(withField(m.answer, m.counter, "three")), m.counter},
		}
		for _, field := range m.required {
			deviations = append(deviations,
				deviation{"without " + field, answering(withoutField(m.answer, field)), "missing " + field},
				deviation{"null " + field, answering(withField(m.answer, field, nil)), "missing " + field})
		}
		if m.method == "SealStoreStatus" {
			const nullName = "null element in secret_names"
			deviations = append(deviations,
				deviation{"null secret name", answering(withField(m.answer, "secret_names", []interface{}{nil})), nullName},
				deviation{"null among the secret names", answering(withField(m.answer, "secret_names", []interface{}{"barrier", nil})), nullName},
				// encoding/json fills the response from a key in any letter case.
				deviation{"null secret name under another spelling", answering(withField(withoutField(m.answer, "secret_names"), "Secret_Names", []interface{}{nil})), nullName},
				deviation{"null secret name under another spelling, next to a valid list", answering(withField(m.answer, "Secret_Names", []interface{}{nil})), nullName},
				// A guard, not a test of the null check: the response's own type
				// refused this answer before that check existed, and still must.
				deviation{"secret names that are no list", answering(withField(m.answer, "secret_names", "barrier")), "secret_names"})
		}
		for _, d := range deviations {
			t.Run(m.method+" "+d.name, func(t *testing.T) {
				ph := withStoreStatus(newPhone(t))
				if d.handler == nil {
					delete(ph.handlers, m.method)
				} else {
					ph.handlers[m.method] = d.handler
				}
				failed, passed := runUSBStoreFamily(t, ph)
				if failed.name != m.method {
					failed, passed = passed, failed
				}
				assert.False(t, failed.ok)
				assert.Contains(t, failed.detail, d.detail)
				assert.True(t, passed.ok, passed.detail)
			})
		}
	}
}

// probeStoreStatus runs the probe over USB against a conformant phone that
// answers method with the raw JSON result, and returns the verdict and the
// output. ok is false when fips140=only refused the Noise key.
func probeStoreStatus(t *testing.T, method, result string) (passed bool, output string, ok bool) {
	t.Helper()
	staticKey, ok := noiseStaticKey(t)
	if !ok {
		return false, "", false
	}
	conformant := answerAs(withStoreStatus(conformantPhone(t)))
	answer := func(req *pairingproto.Request) ([]byte, error) {
		if req.Method == method {
			return pairingproto.EncodeResponse(req.ID, req.Generation, json.RawMessage(result))
		}
		return conformant(req)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	probeEnd, phoneEnd := newPipePair()
	var out bytes.Buffer
	require.NoError(t, servePhone(ctx, phoneEnd, answer, func(ctx context.Context) {
		passed = probeWith(ctx, probeEnd, staticKey, slog.New(slog.DiscardHandler), &out, true)
	}))
	return passed, out.String(), true
}

// A repeated field cannot hide an invalid value: every occurrence in the
// answer the phone sent is checked, whichever comes last.
func TestProbeWith_ChecksEveryOccurrenceOfARepeatedField(t *testing.T) {
	const (
		seal     = "SealStoreStatus"
		password = "PasswordStoreStatus"
		nullName = "null element in secret_names"
	)
	sealWith := func(names string) string { return `{"available":true,"secret_count":0,` + names + `}` }
	cases := []struct {
		name, method, result string
		detail               string // empty: the step passes
	}{
		{"null name first", seal, sealWith(`"secret_names":[null],"secret_names":[]`), nullName},
		{"null name last", seal, sealWith(`"secret_names":[],"secret_names":[null]`), nullName},
		{"null name between", seal, sealWith(`"secret_names":[],"secret_names":["a",null],"secret_names":[]`), nullName},
		{"null name first, in another spelling", seal, sealWith(`"Secret_Names":[null],"Secret_Names":[]`), nullName},
		{"no list first", seal, sealWith(`"secret_names":"a","secret_names":[]`), "secret_names"},
		{"no list last", seal, sealWith(`"secret_names":[],"secret_names":"a"`), "secret_names"},
		{"null required field first", seal, `{"available":null,"available":true,"secret_count":0}`, "missing available"},
		{"null required field last", seal, `{"available":true,"available":null,"secret_count":0}`, "missing available"},
		{"null required field of the password store first", password,
			`{"access_mode":"pin","is_locked":null,"is_locked":false,"barrier_sealed":false,"auto_unsealed":true,"password_count":3}`,
			"missing is_locked"},
		// encoding/json fills the response from a key in any letter case.
		{"null required field in another spelling first", seal, `{"Available":null,"available":true,"secret_count":0}`, "missing available"},
		{"null required field in another spelling last", seal, `{"available":true,"Available":null,"secret_count":0}`, "missing available"},
		{"null required field of the password store in another spelling last", password,
			`{"access_mode":"pin","is_locked":false,"IS_LOCKED":null,"barrier_sealed":false,"auto_unsealed":true,"password_count":3}`,
			"missing is_locked"},
		{"valid required fields in two spellings", seal, `{"Available":false,"available":true,"secret_count":0}`, ""},
		{"valid lists", seal, sealWith(`"secret_names":["a"],"secret_names":[]`), ""},
		{"valid required fields", seal, `{"available":false,"available":true,"secret_count":0}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			passed, out, ok := probeStoreStatus(t, tc.method, tc.result)
			if !ok {
				return
			}
			if tc.detail == "" {
				assert.True(t, passed, out)
				assert.Contains(t, out, "[PASS] "+tc.method)
				return
			}
			assert.False(t, passed, out)
			assert.Regexp(t, `(?m)^  \[FAIL\] `+tc.method+`  -> malformed rpc result for `+tc.method+`: .*`+tc.detail, out)
		})
	}
}

// A repeated field is returned once for each time it occurs, in order, and
// what is not an object is an error, except null, which has no fields.
func TestObjectFields(t *testing.T) {
	fields, err := objectFields([]byte(`{"a": [null], "b": {"a": 1}, "a": []}`))
	require.NoError(t, err)
	assert.Equal(t, []objectField{
		{"a", json.RawMessage(`[null]`)}, {"b", json.RawMessage(`{"a": 1}`)}, {"a", json.RawMessage(`[]`)},
	}, fields)

	fields, err = objectFields([]byte(`null`))
	require.NoError(t, err)
	assert.Empty(t, fields)

	for _, data := range []string{``, `[]`, `"a"`, `{1:2}`, `{"a":}`} {
		_, err := objectFields([]byte(data))
		assert.Error(t, err, "data %q", data)
	}
}
