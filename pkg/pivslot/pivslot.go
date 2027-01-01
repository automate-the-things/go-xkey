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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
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

	// errSlotNotStated is the reason for a refusal when the token answers no
	// question about its slots.
	errSlotNotStated = errors.New("piv: the token does not state what the slot holds")

	// errKeysNotCompared is the reason for a refusal when a public key has no
	// encoding to compare.
	errKeysNotCompared = errors.New("piv: the public keys cannot be compared")
)

// slotModelProvider is a key provider that knows the PIV slots of its token.
// A nil model means that the token has no predefined slots.
type slotModelProvider interface {
	SlotModel() xkms.PIVSlotModel
}

// Signer returns the signer of the key in a PIV slot of the open key backend
// registered as backendName. See BackendSigner.
func Signer(ctx context.Context, backendName string, slot xkms.PIVSlot) (crypto.Signer, error) {
	backend, err := xkms.GetBackend(backendName)
	if err != nil {
		return nil, err
	}
	return BackendSigner(ctx, backend, slot)
}

// BackendSigner returns the signer of the key in a PIV slot of backend, for a
// caller that must not get the key of another backend with the same name.
//
// The slot a listed key states decides, then a PKCS#11 token's own answer for
// the slot; a key that states no slot and only has the slot's key name comes
// last, and on a token only when the token says that the slot is empty or that
// it has no slots. A key is used only when its label is the only one of its
// kind, because a token may find it by that label. The token's own answer is
// used only when the token says that the slot holds a private key, or when it
// is known to be that named key and the token says that the slot is empty or
// that it has no slots. Neither is used when the token cannot say what the slot
// holds. No key is used when the token states another algorithm for the slot. A
// slot that is empty or unknown is refused.
func BackendSigner(ctx context.Context, backend xkms.ServiceBackend, slot xkms.PIVSlot) (crypto.Signer, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	found, err := lookUp(ctx, backend, slot, backend.ListKeys)
	if err != nil {
		return nil, err
	}
	return found.signer(ctx)
}

// KeyToDelete returns the listed key that is to be deleted when a PIV slot of
// the open key backend registered as backendName is emptied. It is chosen by
// the rules of BackendSigner, so it is the key that signs for the slot. It
// fails with ErrKeyNotFound when no listed key is the slot's, also when the
// token answers for the slot with a key that it does not list, and with
// ErrKeyAmbiguous when the slot does not single out one key.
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
	found, err := lookUp(ctx, backend, slot, func(ctx context.Context) ([]*xkms.KeyAttributes, error) {
		return xkms.ListKeys(ctx, backendName)
	})
	if err != nil {
		return nil, err
	}
	if found.key == nil {
		return nil, ErrKeyNotFound
	}
	if !found.token {
		return found.key, nil
	}

	signer, err := found.signer(ctx)
	if len(found.keys.inSlot) == 1 {
		// A key that states the slot can be deleted even if it cannot sign.
		if errors.Is(err, ErrKeyAmbiguous) {
			return nil, err
		}
		return found.key, nil
	}
	if err != nil {
		return nil, errors.Join(ErrKeyAmbiguous, err)
	}
	named, err := isKey(ctx, backend, found.key, signer.Public())
	if err != nil {
		return nil, errors.Join(ErrKeyAmbiguous, err)
	}
	if !named {
		return nil, ErrKeyNotFound
	}
	return found.key, nil
}

// slotLookup is the choice among the listed keys of a backend for one slot.
type slotLookup struct {
	backend xkms.ServiceBackend
	slot    xkms.PIVSlot
	name    string // name of the slot's key
	token   bool
	keys    slotKeys
	key     *xkms.KeyAttributes // the listed key that fits, or nil
}

// lookUp chooses among the keys that list returns for backend. A slot that is
// empty or unknown is refused.
func lookUp(ctx context.Context, backend xkms.ServiceBackend, slot xkms.PIVSlot,
	list func(context.Context) ([]*xkms.KeyAttributes, error)) (*slotLookup, error) {
	// Without a valid slot, every key that states no slot would match.
	if err := xkms.ValidatePIVSlot(slot); err != nil {
		return nil, fmt.Errorf("%w: %q", err, string(slot))
	}
	listed, err := list(ctx)
	if err != nil {
		return nil, err
	}

	// A token may be registered under any name, so its type decides.
	token := backend.Type() == xkms.StorePKCS11
	name := "piv-" + string(slot)
	keys := sortKeys(listed, token, slot, name)
	key, err := keys.single(name)
	if err != nil {
		return nil, err
	}
	return &slotLookup{backend: backend, slot: slot, name: name, token: token, keys: keys, key: key}, nil
}

// signer returns the signer of the slot's key. A token has a say in it.
func (l *slotLookup) signer(ctx context.Context) (crypto.Signer, error) {
	switch {
	case l.token && len(l.keys.inSlot) == 0:
		return tokenSigner(ctx, l.backend, l.slot, l.name, l.keys)
	case l.key == nil:
		return nil, ErrKeyNotFound
	}
	signer, err := l.backend.Signer(ctx, l.key)
	if err != nil {
		return nil, err
	}
	if l.token && statesOther(l.backend, l.slot, signer.Public()) {
		return nil, ErrKeyAmbiguous
	}
	return signer, nil
}

// tokenSigner asks a token for the key of a slot that no listed key states: a
// hardware token may not list it. A listed key with the slot's key name says
// nothing about another key that the token answers with.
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
		if keys.named != nil && errors.Is(err, xkms.ErrBackendKeyNotFound) && StatesNoKey(backend, slot) {
			return backend.Signer(ctx, keys.named)
		}
		return nil, err
	}
	// A token without PIV slots answers by the name alone, so the answer counts
	// only with the token's word that the slot holds a key, which this one does
	// not contradict. Otherwise it must be the named key, and the token must say
	// that the slot is empty or that it has no slots.
	info, noSlots, err := occupancy(backend, slot)
	switch {
	case info != nil && info.Occupied:
		if otherAlgorithm(info.KeyAlgorithm, signer.Public()) {
			return nil, ErrKeyAmbiguous
		}
	case noSlots, info != nil:
		named, err := isKey(ctx, backend, keys.named, signer.Public())
		if !named {
			return nil, errors.Join(ErrKeyAmbiguous, err)
		}
	default:
		return nil, errors.Join(ErrKeyAmbiguous, err)
	}
	if keys.misnamed != nil {
		other, err := backend.Signer(ctx, keys.misnamed)
		if err != nil {
			return nil, errors.Join(ErrKeyAmbiguous, err)
		}
		if same, err := compareKeys(signer.Public(), other.Public()); same || err != nil {
			return nil, errors.Join(ErrKeyAmbiguous, err)
		}
	}
	return signer, nil
}

// StatesNoKey reports whether the token of backend positively says that it has
// no slots or that the slot holds no private key. Any doubt is false. A caller
// that got "key not found" for a slot needs it to call the slot empty.
func StatesNoKey(backend xkms.ServiceBackend, slot xkms.PIVSlot) bool {
	info, noSlots, _ := occupancy(backend, slot)
	return noSlots || info != nil && !info.Occupied
}

// statesOther reports whether the token positively says that the slot holds a
// private key of another algorithm than that of public. Any doubt is false.
func statesOther(backend xkms.ServiceBackend, slot xkms.PIVSlot, public crypto.PublicKey) bool {
	info, _, _ := occupancy(backend, slot)
	return info != nil && info.Occupied && otherAlgorithm(info.KeyAlgorithm, public)
}

// occupancy returns what the token now says about the slot, or the reason why it
// says nothing. noSlots means that the token says it has no slots; info is then
// nil without an error. The answer does not include the public key of the slot.
func occupancy(backend xkms.ServiceBackend, slot xkms.PIVSlot) (info *xkms.PIVSlotOccupancyInfo, noSlots bool, err error) {
	provider, ok := backend.KeyProvider().(slotModelProvider)
	if !ok {
		return nil, false, errSlotNotStated
	}
	model := provider.SlotModel()
	if model == nil {
		return nil, true, nil
	}
	if err := model.Refresh(); err != nil {
		return nil, false, err
	}
	info, err = model.SlotOccupancy(slot)
	if err != nil {
		return nil, false, err
	}
	if info == nil {
		return nil, false, errSlotNotStated
	}
	return info, false, nil
}

// otherAlgorithm reports whether stated, a token's description of a key such
// as "ECDSA P-256", names another family of algorithms than that of public. A
// description that names no known family contradicts nothing.
func otherAlgorithm(stated string, public crypto.PublicKey) bool {
	stated = strings.ToUpper(stated)
	switch {
	case strings.HasPrefix(stated, "RSA"):
		_, ok := public.(*rsa.PublicKey)
		return !ok
	case strings.HasPrefix(stated, "EC"):
		_, ok := public.(*ecdsa.PublicKey)
		return !ok
	case strings.HasPrefix(stated, "ED"):
		_, ok := public.(ed25519.PublicKey)
		return !ok
	}
	return false
}

// isKey reports whether public is known to be the public key of the listed key
// attrs. No listed key is false; one that cannot be read or compared is false
// with the failure.
func isKey(ctx context.Context, backend xkms.ServiceBackend, attrs *xkms.KeyAttributes, public crypto.PublicKey) (bool, error) {
	if attrs == nil {
		return false, nil
	}
	signer, err := backend.Signer(ctx, attrs)
	if err != nil {
		return false, err
	}
	return compareKeys(public, signer.Public())
}

// compareKeys reports whether a and b are the same key, or why they cannot be
// compared.
func compareKeys(a, b crypto.PublicKey) (bool, error) {
	aDER, aErr := x509.MarshalPKIXPublicKey(a)
	bDER, bErr := x509.MarshalPKIXPublicKey(b)
	if err := errors.Join(aErr, bErr); err != nil {
		return false, fmt.Errorf("%w: %w", errKeysNotCompared, err)
	}
	return bytes.Equal(aDER, bDER), nil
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
