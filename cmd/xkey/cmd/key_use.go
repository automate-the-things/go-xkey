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

package cmd

import (
	"context"
	"crypto"
	"io"
	"log/slog"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	pkgxkms "github.com/jeremyhahn/go-xkms/sdk/go/xkms"
)

// The key-use event go-xkms writes for a key used through its service. A key
// used through its backend's own signer, decrypter or key agreement is not
// seen by the service, so a keyUseRecorder writes the same event for it.
const (
	keyUseAction   = "key_use"
	keyUseResource = "keys"

	keyUseSign    = "sign"
	keyUseDecrypt = "decrypt"
	keyUseDerive  = "derive_key"

	keyUseAllowed       = "allow"
	keyUseReasonAllowed = "allowed"
)

// keyUseRecorder records the uses of the keys of one backend.
type keyUseRecorder struct {
	sink    xkms.QRDBNodeAuditLogger
	backend string
}

// record writes one use of the key keyID. The event is stored when it returns;
// the caller uses the key only after that, so no use is without an event.
func (r keyUseRecorder) record(ctx context.Context, keyID, operation string) error {
	return r.sink.Emit(ctx, xkms.QRDBNodeAuditEvent{
		Timestamp: time.Now().UTC(),
		Actor:     xkms.LocalServiceSubject,
		TenantID:  xkms.ScopeSystemTenant,
		Resource:  keyUseResource,
		Action:    keyUseAction,
		Outcome:   keyUseAllowed,
		Attributes: map[string]any{
			"resource_id": keyID,
			"tenant":      xkms.ScopeSystemTenant,
			"backend":     r.backend,
			"key_id":      keyID,
			// The backend's own handle does not say which version it uses.
			"version":   "",
			"operation": operation,
			"reason":    keyUseReasonAllowed,
		},
	})
}

// signer returns signer with each signature recorded as a use of keyID.
func (r keyUseRecorder) signer(ctx context.Context, signer crypto.Signer, keyID string) crypto.Signer {
	return recordedSigner{Signer: signer, use: func() error { return r.record(ctx, keyID, keyUseSign) }}
}

// slotSigner is signer for the key in a PIV slot.
func (r keyUseRecorder) slotSigner(ctx context.Context, signer crypto.Signer, slot xkms.PIVSlot) crypto.Signer {
	return r.signer(ctx, signer, pkgxkms.PivSlotCN(slot))
}

type recordedSigner struct {
	crypto.Signer
	use func() error
}

func (s recordedSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := s.use(); err != nil {
		return nil, err
	}
	return s.Signer.Sign(rand, digest, opts)
}

type recordedDecrypter struct {
	crypto.Decrypter
	use func() error
}

func (d recordedDecrypter) Decrypt(rand io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	if err := d.use(); err != nil {
		return nil, err
	}
	return d.Decrypter.Decrypt(rand, msg, opts)
}

// provider returns keys with each signature, decryption and key agreement
// recorded. It offers key agreement only when keys does.
func (r keyUseRecorder) provider(keys xkms.KeyProvider) xkms.KeyProvider {
	recorded := recordedKeys{KeyProvider: keys, recorder: r}
	if agreement, ok := keys.(xkms.KeyAgreementProvider); ok {
		return recordedAgreementKeys{recordedKeys: recorded, agreement: agreement}
	}
	return recorded
}

type recordedKeys struct {
	xkms.KeyProvider
	recorder keyUseRecorder
}

func (k recordedKeys) Signer(ctx context.Context, attrs *xkms.KeyAttributes) (crypto.Signer, error) {
	signer, err := k.KeyProvider.Signer(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return k.recorder.signer(ctx, signer, attrs.CN), nil
}

func (k recordedKeys) Decrypter(ctx context.Context, attrs *xkms.KeyAttributes) (crypto.Decrypter, error) {
	decrypter, err := k.KeyProvider.Decrypter(ctx, attrs)
	if err != nil {
		return nil, err
	}
	keyID := attrs.CN
	return recordedDecrypter{Decrypter: decrypter, use: func() error {
		return k.recorder.record(ctx, keyID, keyUseDecrypt)
	}}, nil
}

type recordedAgreementKeys struct {
	recordedKeys
	agreement xkms.KeyAgreementProvider
}

func (k recordedAgreementKeys) DeriveKeyECDH(ctx context.Context, attrs *xkms.KeyAttributes, peer []byte, params *xkms.KDFParams) ([]byte, error) {
	if err := k.recorder.record(ctx, attrs.CN, keyUseDerive); err != nil {
		return nil, err
	}
	return k.agreement.DeriveKeyECDH(ctx, attrs, peer, params)
}

func (k recordedAgreementKeys) SupportedCurves() []string { return k.agreement.SupportedCurves() }

// recordedBackend is a key backend whose key provider records each key use.
type recordedBackend struct {
	xkms.ServiceBackend
	keys xkms.KeyProvider
}

func (b recordedBackend) KeyProvider() xkms.KeyProvider { return b.keys }

// recordedBackends returns xkms.GetBackend with the key uses of each backend
// recorded in sink.
func recordedBackends(sink xkms.QRDBNodeAuditLogger) func(name string) (xkms.ServiceBackend, error) {
	return func(name string) (xkms.ServiceBackend, error) {
		backend, err := xkms.GetBackend(name)
		if err != nil {
			return nil, err
		}
		keys := keyUseRecorder{sink: sink, backend: name}.provider(backend.KeyProvider())
		return recordedBackend{ServiceBackend: backend, keys: keys}, nil
	}
}

// pivKeyUse is where the uses of PIV keys are recorded. The function that
// opens the PIV key backend sets it.
var pivKeyUse xkms.QRDBNodeAuditLogger

// pivKeyUseRecorder records the uses of the PIV keys of backendType, in the
// log when no PIV key backend has set another place.
func pivKeyUseRecorder(backendType PIVBackendType) keyUseRecorder {
	sink := pivKeyUse
	if sink == nil {
		sink = logKeyUse(nil)
	}
	return keyUseRecorder{sink: sink, backend: string(backendType)}
}

// recordPIVGenerate records the signature a new PIV key makes for its own
// certificate or request. The PIV manager signs with the key itself, so the
// event is written before the key is generated. A key generated for its public
// key alone signs nothing.
func recordPIVGenerate(ctx context.Context, backendType PIVBackendType, slot xkms.PIVSlot, outputFormat string) error {
	if outputFormat == "public-key" {
		return nil
	}
	return pivKeyUseRecorder(backendType).record(ctx, pkgxkms.PivSlotCN(slot), keyUseSign)
}

// logKeyUse returns the key-use sink of a command that has no audit store: the
// events go to the structured log. A nil logger is slog.Default().
func logKeyUse(logger *slog.Logger) xkms.QRDBNodeAuditLogger {
	return audit.NewSharedKeyUseSink(nil, "", logger)
}
