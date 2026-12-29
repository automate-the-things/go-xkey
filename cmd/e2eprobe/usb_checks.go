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
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// The store status methods. They are the names go-xkms's USB client sends
// (v0.67.0-alpha, pkg/api/transport/usb/transport.go); the SDK exports no
// constant for them.
const (
	methodPasswordStoreStatus = "PasswordStoreStatus"
	methodSealStoreStatus     = "SealStoreStatus"
)

// usbStoreFamily checks that the phone answers the password store and seal
// store status methods. The checks are of the methods, not of the stores: an
// answer that decodes passes whatever state it reports, a locked password
// store or an unavailable seal store included.
func usbStoreFamily(p *prober) {
	for _, method := range []string{methodPasswordStoreStatus, methodSealStoreStatus} {
		decodeResult(p, method, method, nil, newStoreStatus(method))
	}
}

// newStoreStatus returns the decoder of method's answer, or nil when method
// is not a store status method.
func newStoreStatus(method string) *storeStatus {
	switch method {
	case methodPasswordStoreStatus:
		return &storeStatus{
			response: &transport.PasswordStoreStatusResponse{},
			required: []string{"access_mode", "is_locked", "barrier_sealed", "auto_unsealed", "password_count"},
		}
	case methodSealStoreStatus:
		return &storeStatus{
			response: &transport.SealStoreStatusResponse{},
			required: []string{"available", "secret_count"}, // sealer_id and secret_names may be left out
			lists:    []string{"secret_names"},
		}
	default:
		return nil
	}
}

// checkRawResult checks a store status answer as the phone sent it. A map of
// its fields keeps only the last value of a field that is repeated, so the
// check has to come before that conversion. Other methods are not checked.
func checkRawResult(method string, raw []byte) error {
	status := newStoreStatus(method)
	if status == nil {
		return nil
	}
	return json.Unmarshal(raw, status)
}

// storeStatus decodes a status answer into response, and refuses one that
// lacks a required field or has a null element in one of lists: each would
// otherwise decode as its zero value. A list itself may be left out. A
// required field must be present under its exact name. When a field is
// repeated, in any letter case, each of its values must be valid.
type storeStatus struct {
	response interface{}
	required []string
	lists    []string
}

// UnmarshalJSON implements json.Unmarshaler.
func (s *storeStatus) UnmarshalJSON(data []byte) error {
	fields, err := objectFields(data)
	if err != nil {
		return err
	}
	var missing []string
	for _, name := range s.required {
		found, null := false, false
		for _, field := range fields {
			found = found || field.name == name
			// encoding/json fills response from a key in any letter case.
			null = null || strings.EqualFold(field.name, name) && string(field.value) == "null"
		}
		if !found || null {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return &MessageError{Msg: fmt.Sprintf("missing %s in the response", strings.Join(missing, ", "))}
	}
	for _, name := range s.lists {
		// encoding/json fills response from a key in any letter case.
		for _, field := range fields {
			if !strings.EqualFold(field.name, name) {
				continue
			}
			// A value that is not a list is left for response's own type to refuse.
			var elements []interface{}
			if json.Unmarshal(field.value, &elements) == nil && slices.Contains(elements, nil) {
				return &MessageError{Msg: fmt.Sprintf("null element in %s in the response", name)}
			}
		}
	}
	return json.Unmarshal(data, s.response)
}

// objectField is one field of a JSON object.
type objectField struct {
	name  string
	value json.RawMessage
}

// objectFields returns the fields of the JSON object data in their order, a
// repeated field once for each time it occurs. null has no fields.
func objectFields(data []byte) ([]objectField, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	start, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if start == nil {
		return nil, nil
	}
	if start != json.Delim('{') {
		return nil, &MessageError{Msg: "the response is not a JSON object"}
	}
	var fields []objectField
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := token.(string) // the decoder accepts only a string here
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		fields = append(fields, objectField{name, value})
	}
	return fields, nil
}
