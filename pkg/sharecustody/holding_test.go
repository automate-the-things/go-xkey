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

package sharecustody

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// secretForms returns the forms in which an output could show the envelope or
// the sealed share in it.
func secretForms(envelope []byte) []string {
	var forms []string
	for _, secret := range [][]byte{envelope, []byte(testCiphertext)} {
		forms = append(forms,
			string(secret),
			base64.StdEncoding.EncodeToString(secret),
			hex.EncodeToString(secret),
			strings.ToUpper(hex.EncodeToString(secret)),
			strings.Trim(fmt.Sprintf("%d", secret), "[]"),
			strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", secret), "[]byte{"), "}"),
		)
	}
	return forms
}

// TestHolding_StringAndJSONHoldNoSecret prints a holding in every way that Go
// code prints a value, and looks for the envelope in each output.
func TestHolding_StringAndJSONHoldNoSecret(t *testing.T) {
	h := sampleHolding(t, "ops")
	forms := secretForms(h.Envelope())

	type inUnexportedField struct {
		value   Holding
		pointer *Holding
	}
	outputs := map[string]string{
		"String": h.String(),
		"error":  (&HoldingError{Name: h.Name, Err: ErrHoldingExists}).Error(),
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o"} {
		outputs[verb+" of the value"] = fmt.Sprintf(verb, *h)
		outputs[verb+" of the pointer"] = fmt.Sprintf(verb, h)
		outputs[verb+" of a slice"] = fmt.Sprintf(verb, []Holding{*h})
		outputs[verb+" of a field"] = fmt.Sprintf(verb, inUnexportedField{value: *h, pointer: h})
	}
	for name, value := range map[string]any{"value": *h, "pointer": h, "slice": []*Holding{h}} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("Marshal %s: %v", name, err)
		}
		outputs["JSON of the "+name] = string(encoded)

		var text, structured bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("test", "holding", value)
		slog.New(slog.NewJSONHandler(&structured, nil)).Info("test", "holding", value)
		outputs["text log of the "+name] = text.String()
		outputs["JSON log of the "+name] = structured.String()
	}

	for name, output := range outputs {
		if output == "" {
			t.Errorf("%s printed nothing", name)
		}
		for _, form := range forms {
			if strings.Contains(output, form) {
				t.Errorf("%s shows the envelope: %s", name, output)
			}
		}
	}
	if !strings.Contains(h.String(), `"ops"`) || !strings.Contains(h.String(), `"alice"`) {
		t.Errorf("String() = %s, want the name and the holder", h)
	}
}

// TestNewHolding_FieldsComeFromTheEnvelope verifies that the scope, the
// domain, the holder, the index and the suite are the envelope's.
func TestNewHolding_FieldsComeFromTheEnvelope(t *testing.T) {
	h := sampleHolding(t, "ops")
	if h.Scope != "tenant:acme" || h.Domain != "unseal" || h.Username != "alice" || h.ShareIndex != 1 || h.Suite != "mlkem768-x25519" {
		t.Fatalf("NewHolding() = %v", h)
	}
}

// TestNewHolding_RefusesWhatIsNoEnvelope verifies that an opened share is not
// taken, and that the error does not repeat any of it.
func TestNewHolding_RefusesWhatIsNoEnvelope(t *testing.T) {
	const opened = "QUJDREVGR0hJSktMTU5PUA=="
	for name, input := range map[string]string{
		"opened share":         opened,
		"opened share as JSON": `{"share_data":"` + opened + `"}`,
		"no ciphertext":        `{"version":1,"holder":"alice"}`,
		"empty":                "",
	} {
		t.Run(name, func(t *testing.T) {
			h, err := NewHolding("ops", "https://xkms.example.com", []byte(input), time.Now())
			if !errors.Is(err, ErrInvalidEnvelope) || h != nil {
				t.Fatalf("NewHolding() = %v, %v, want ErrInvalidEnvelope", h, err)
			}
			if err.Error() != ErrInvalidEnvelope.Error() {
				t.Fatalf("the error says more than that the input is no envelope: %v", err)
			}
		})
	}
}

// TestHolding_Validate changes one field of a valid holding at a time.
func TestHolding_Validate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Holding)
		field  string
	}{
		{"no name", func(h *Holding) { h.Name = "" }, "name"},
		{"space before the name", func(h *Holding) { h.Name = " ops" }, "name"},
		{"line break in the name", func(h *Holding) { h.Name = "a\nb" }, "name"},
		{"name of invalid UTF-8", func(h *Holding) { h.Name = "ops\xff" }, "name"},
		{"long name", func(h *Holding) { h.Name = strings.Repeat("a", maxNameLength+1) }, "name"},
		{"no server", func(h *Holding) { h.Server = "" }, "server"},
		{"server that is no address", func(h *Holding) { h.Server = "https://%zz" }, "server"},
		{"password in the server", func(h *Holding) { h.Server = "https://alice:hunter2@xkms.example.com" }, "server"},
		{"no scope", func(h *Holding) { h.Scope = "" }, "scope"},
		{"no domain", func(h *Holding) { h.Domain = "" }, "domain"},
		{"escape sequence in the holder", func(h *Holding) { h.Username = "a\x1b[2J" }, "username"},
		{"no suite", func(h *Holding) { h.Suite = "" }, "suite"},
		{"index 0", func(h *Holding) { h.ShareIndex = 0 }, "share index"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := sampleHolding(t, "ops")
			tc.mutate(h)
			err := h.Validate()
			var field *HoldingFieldError
			if !errors.Is(err, ErrInvalidHolding) || !errors.As(err, &field) || field.Field != tc.field {
				t.Fatalf("Validate() = %v, want an error about the %s", err, tc.field)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("the error repeats the value: %v", err)
			}
		})
	}

	if err := sampleHolding(t, strings.Repeat("a", maxNameLength)).Validate(); err != nil {
		t.Fatalf("Validate() of the longest name = %v", err)
	}
	if err := (*Holding)(nil).Validate(); !errors.Is(err, ErrInvalidHolding) {
		t.Fatalf("Validate() of nil = %v, want ErrInvalidHolding", err)
	}
	noEnvelope := sampleHolding(t, "ops")
	noEnvelope.envelope = nil
	if err := noEnvelope.Validate(); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatalf("Validate() without an envelope = %v, want ErrInvalidEnvelope", err)
	}
}

// TestHolding_EnvelopeIsACopy verifies that neither the caller's bytes nor the
// returned ones change the holding.
func TestHolding_EnvelopeIsACopy(t *testing.T) {
	given := sampleEnvelope(t)
	h, err := NewHolding("ops", "https://xkms.example.com", given, time.Now())
	if err != nil {
		t.Fatalf("NewHolding: %v", err)
	}
	clear(given)
	clear(h.Envelope())
	if !bytes.Equal(h.Envelope(), sampleEnvelope(t)) {
		t.Fatal("the envelope of the holding changed")
	}
	if (*Holding)(nil).Envelope() != nil || (&Holding{}).Envelope() != nil {
		t.Fatal("a holding without an envelope returned one")
	}
}
