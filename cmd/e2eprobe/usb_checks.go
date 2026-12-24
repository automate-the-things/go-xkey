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
	decodeResult(p, methodPasswordStoreStatus, methodPasswordStoreStatus, nil, &storeStatus{
		response: &transport.PasswordStoreStatusResponse{},
		required: []string{"access_mode", "is_locked", "barrier_sealed", "auto_unsealed", "password_count"},
	})
	decodeResult(p, methodSealStoreStatus, methodSealStoreStatus, nil, &storeStatus{
		response: &transport.SealStoreStatusResponse{},
		required: []string{"available", "secret_count"}, // sealer_id and secret_names may be left out
		lists:    []string{"secret_names"},
	})
}

// storeStatus decodes a status answer into response, and refuses one that
// lacks a required field or has a null element in one of lists: each would
// otherwise decode as its zero value. A list itself may be left out.
type storeStatus struct {
	response interface{}
	required []string
	lists    []string
}

// UnmarshalJSON implements json.Unmarshaler.
func (s *storeStatus) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	var missing []string
	for _, name := range s.required {
		if value, ok := fields[name]; !ok || string(value) == "null" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return &MessageError{Msg: fmt.Sprintf("missing %s in the response", strings.Join(missing, ", "))}
	}
	for _, name := range s.lists {
		// encoding/json fills response from a key in any letter case.
		for key, value := range fields {
			if !strings.EqualFold(key, name) {
				continue
			}
			// A value that is not a list is left for response's own type to refuse.
			var elements []interface{}
			if json.Unmarshal(value, &elements) == nil && slices.Contains(elements, nil) {
				return &MessageError{Msg: fmt.Sprintf("null element in %s in the response", name)}
			}
		}
	}
	return json.Unmarshal(data, s.response)
}
