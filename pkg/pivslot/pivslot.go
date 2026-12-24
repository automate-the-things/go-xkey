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

// Package pivslot finds the key of a PIV slot and requests certificates for
// it. The CLI and the desktop app share it, so that every certificate request
// for a slot is signed by the same key. The SDK's slot request
// (GeneratePIVCSR) looks the key up by its name first, so it is not used.
package pivslot

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"strings"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

var (
	// ErrKeyNotFound indicates a slot without a key in a backend whose list
	// of keys is complete.
	ErrKeyNotFound = errors.New("piv: no key in the slot")

	// ErrKeyAmbiguous indicates the lookup of a slot does not single out its
	// key: several keys have the same label or state the same slot, or the
	// token answered, or could answer, with a key that is not the slot's.
	ErrKeyAmbiguous = errors.New("piv: the token does not single out the key of the slot")
)

// slotModelProvider is a key provider that knows the PIV slots of its token.
// A nil model means that the token has no predefined slots.
type slotModelProvider interface {
	SlotModel() xkms.PIVSlotModel
}

// Signer returns the signer of the key in a PIV slot of the open key backend
// registered as backendName. The slot a listed key states decides, then a
// PKCS#11 token's own answer for the slot; a key that states no slot and only
// has the slot's key name comes last, and on a token only when the token says
// that the slot is empty or that it has no slots. A key is used only when its
// label is the only one of its kind, because a token may find it by that label.
func Signer(ctx context.Context, backendName string, slot xkms.PIVSlot) (crypto.Signer, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	backend, err := xkms.GetBackend(backendName)
	if err != nil {
		return nil, err
	}
	listed, err := backend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}

	// A token may be registered under any name, so its type decides.
	token := backend.Type() == xkms.StorePKCS11
	name := "piv-" + string(slot)
	keys := sortKeys(listed, token, slot, name)
	key, err := keys.single(name)
	switch {
	case err != nil:
		return nil, err
	case token && len(keys.inSlot) == 0:
		return tokenSigner(ctx, backend, slot, name, keys)
	case key == nil:
		return nil, ErrKeyNotFound
	}
	return backend.Signer(ctx, key)
}

// KeyToDelete returns the listed key that is to be deleted when a PIV slot of
// the open key backend registered as backendName is emptied. It is the key
// that states the slot, or, when no listed key does, the key that states no
// slot and has the slot's key name. It fails with ErrKeyNotFound when no key
// fits, and with ErrKeyAmbiguous when the slot does not single out one key.
// Unlike Signer it does not ask a token for a key that is not listed.
func KeyToDelete(ctx context.Context, backendName string, slot xkms.PIVSlot) (*xkms.KeyAttributes, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	backend, err := xkms.GetBackend(backendName)
	if err != nil {
		return nil, err
	}
	// Unlike the backend's own list, this one names the backend in each key,
	// so that xkms.DeleteKey deletes the key there.
	listed, err := xkms.ListKeys(ctx, backendName)
	if err != nil {
		return nil, err
	}
	name := "piv-" + string(slot)
	key, err := sortKeys(listed, backend.Type() == xkms.StorePKCS11, slot, name).single(name)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, ErrKeyNotFound
	}
	return key, nil
}

// tokenSigner asks a token for the key of a slot that no listed key states: a
// hardware token may not list it.
func tokenSigner(ctx context.Context, backend xkms.ServiceBackend, slot xkms.PIVSlot, name string, keys slotKeys) (crypto.Signer, error) {
	signer, err := backend.Signer(ctx, &xkms.KeyAttributes{
		CN:        name,
		PIVSlot:   string(slot),
		StoreType: backend.Type(),
		KeyType:   xkms.KeyTypeSigning,
	})
	if err != nil {
		// "Key not found" is not ErrKeyNotFound and does not suffice for the
		// named key: the SDK reports other failures to reach a key that way too.
		if keys.named != nil && errors.Is(err, xkms.ErrBackendKeyNotFound) && statesNoKey(backend, slot) {
			return backend.Signer(ctx, keys.named)
		}
		return nil, err
	}
	// A token without PIV slots answers by the name alone.
	if keys.misnamed != nil {
		other, err := backend.Signer(ctx, keys.misnamed)
		if err != nil {
			return nil, errors.Join(ErrKeyAmbiguous, err)
		}
		if !differentKeys(signer.Public(), other.Public()) {
			return nil, ErrKeyAmbiguous
		}
	}
	return signer, nil
}

// statesNoKey reports whether the token positively says that it has no slots
// or that the slot holds no private key. Any doubt is false.
func statesNoKey(backend xkms.ServiceBackend, slot xkms.PIVSlot) bool {
	provider, ok := backend.KeyProvider().(slotModelProvider)
	if !ok {
		return false
	}
	model := provider.SlotModel()
	if model == nil {
		return true
	}
	if err := model.Refresh(); err != nil {
		return false
	}
	info, err := model.SlotOccupancy(slot)
	return err == nil && info != nil && !info.Occupied
}

// differentKeys reports whether a and b are known to be different keys.
func differentKeys(a, b crypto.PublicKey) bool {
	aDER, aErr := x509.MarshalPKIXPublicKey(a)
	bDER, bErr := x509.MarshalPKIXPublicKey(b)
	return aErr == nil && bErr == nil && !bytes.Equal(aDER, bDER)
}

// slotKeys are the listed keys that matter to the lookup of one slot.
type slotKeys struct {
	inSlot   []*xkms.KeyAttributes // state the slot
	foreign  bool                  // another tenant's key on the token states the slot
	named    *xkms.KeyAttributes   // has the slot's key name and states no slot
	misnamed *xkms.KeyAttributes   // has the slot's key name and is not the slot's key
	labels   map[string]int        // number of keys per label
}

// sortKeys sorts the listed keys for the lookup of slot, whose key is named
// name. Only the platform's own keys can be the slot's key. The slots and
// labels of a token are shared, so there another tenant's key counts as well.
func sortKeys(listed []*xkms.KeyAttributes, token bool, slot xkms.PIVSlot, name string) slotKeys {
	keys := slotKeys{labels: map[string]int{}}
	for _, attrs := range listed {
		if attrs == nil {
			continue
		}
		own := xkms.ScopeIsSystem(attrs.TenantID)
		if !own && !token {
			continue
		}
		keys.labels[attrs.CN]++
		switch {
		case strings.EqualFold(attrs.PIVSlot, string(slot)):
			if own {
				keys.inSlot = append(keys.inSlot, attrs)
			} else {
				keys.foreign = true
			}
		case attrs.CN != name:
		case own && attrs.PIVSlot == "":
			keys.named = attrs
		default:
			keys.misnamed = attrs
		}
	}
	return keys
}

// single returns the one listed key that fits the slot whose key is named
// name, or nil when none does. The slot a key states decides; the name counts
// only when no key states the slot. Several keys that fit, or that share the
// label of the one that does, are ErrKeyAmbiguous.
func (k slotKeys) single(name string) (*xkms.KeyAttributes, error) {
	switch {
	case k.foreign, len(k.inSlot) > 1:
		return nil, ErrKeyAmbiguous
	case len(k.inSlot) == 1:
		if k.labels[k.inSlot[0].CN] > 1 {
			return nil, ErrKeyAmbiguous
		}
		return k.inSlot[0], nil
	case k.labels[name] > 1:
		return nil, ErrKeyAmbiguous
	}
	return k.named, nil
}

// CreateCSR returns a PEM certificate request signed by signer. Without
// Subject Alternative Names (sans is nil) it has the content the SDK's slot
// request gives it.
func CreateCSR(signer crypto.Signer, subject xkms.TrustedCASubject, sans *xkms.TrustedCASubjectAlternativeNames) ([]byte, error) {
	if sans != nil {
		return xkms.CreateCSRWithKey(&xkms.TrustedCACertificateRequest{Subject: subject, SANS: sans}, signer)
	}

	name := pkix.Name{CommonName: subject.CommonName}
	for _, field := range []struct {
		value string
		dst   *[]string
	}{
		{subject.Organization, &name.Organization},
		{subject.OrganizationalUnit, &name.OrganizationalUnit},
		{subject.Country, &name.Country},
		{subject.Province, &name.Province},
		{subject.Locality, &name.Locality},
	} {
		if field.value != "" {
			*field.dst = []string{field.value}
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: name}, signer)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}
