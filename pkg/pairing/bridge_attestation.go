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

package pairing

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	gotpm2 "github.com/google/go-tpm/tpm2"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// TCG/IDevID enrollment defaults and limits.
const (
	// BackendTPM2 is the backend name assumed when a remote.* attestation
	// request does not name one explicitly.
	BackendTPM2 = "tpm2"

	// DefaultPCRBank is the PCR hash bank assumed when a quote request does
	// not name one.
	DefaultPCRBank = "sha256"

	// maxPCRIndex is the highest PCR index addressable on a PC Client TPM.
	maxPCRIndex = 23
)

// TPMEnroller is the narrow slice of TPM 2.0 functionality the bridge needs to
// answer a phone that is acting as the Certificate Authority for TCG-CSR-IDEVID
// device enrollment. It covers CSR production, credential activation, quoting,
// the attestation key's public area, and provisioning of the CA-issued
// certificates.
//
// *github.com/jeremyhahn/go-xkms/sdk/go.TPM2 satisfies this interface; the
// interface exists so the bridge handlers stay testable without a TPM or a
// simulator. It is deliberately not the full TrustedPlatformModule surface.
type TPMEnroller interface {
	// EKCertificate returns the manufacturer Endorsement Key certificate.
	// The CA uses it to establish that the TPM is genuine.
	EKCertificate() (*x509.Certificate, error)

	// IAKAttributes returns the Initial Attestation Key attributes, including
	// its TPM2B_PUBLIC public area and PCR hash algorithm.
	IAKAttributes() (*xkms.KeyAttributes, error)

	// IDevIDAttributes returns the Initial Device Identity Key attributes.
	IDevIDAttributes() (*xkms.KeyAttributes, error)

	// CreateTCG_CSR_IDEVID builds a TCG-CSR-IDEVID enrollment package binding
	// the IDevID key to the IAK and the IAK to the EK.
	CreateTCG_CSR_IDEVID(
		ekCert *x509.Certificate,
		akAttrs *xkms.KeyAttributes,
		idevidAttrs *xkms.KeyAttributes) (xkms.TCG_CSR_IDEVID, error)

	// ActivateCredential runs TPM2_ActivateCredential over a challenge the CA
	// produced with TPM2_MakeCredential, returning the recovered secret.
	ActivateCredential(credentialBlob, encryptedSecret []byte) ([]byte, error)

	// Quote produces a TPM2 quote over the named PCRs, bound to nonce and
	// signed by the IAK.
	Quote(pcrs []uint, nonce []byte) (xkms.Quote, error)

	// FixedProperties returns the TPM's fixed capability properties, used here
	// for the manufacturer identifier reported to the CA.
	FixedProperties() (*xkms.PropertiesFixed, error)

	// ProvisionIAKCert stores the CA-issued IAK certificate.
	ProvisionIAKCert(_ []byte, cert *x509.Certificate) error

	// ProvisionIDevIDCert stores the CA-issued IDevID certificate.
	ProvisionIDevIDCert(_ []byte, cert *x509.Certificate) error
}

// enrollmentCertSlots is what storing a pair needs of a TPM besides
// TPMEnroller, to put the previous pair back when the second write fails. It
// is asked for and not required of a TPMEnroller, so that an implementation
// outside this package stays one. The SDK's TPM has it.
type enrollmentCertSlots interface {
	// IAKCertificate returns the stored IAK certificate.
	IAKCertificate() (*x509.Certificate, error)

	// IDevIDCertificate returns the stored IDevID certificate.
	IDevIDCertificate() (*x509.Certificate, error)

	// DeleteIAKCertificate removes the stored IAK certificate: the rollback
	// when there was no IAK certificate before.
	DeleteIAKCertificate(hierarchyAuth []byte) error
}

// errNoEnrollmentRollback is joined to a failed IDevID write on a TPM that
// does not give access to its certificate slots.
var errNoEnrollmentRollback = errors.New(
	"pairing: this TPM cannot restore the previous enrollment certificates; the new IAK certificate stays stored")

// Compile-time proof that the concrete TPM satisfies the narrow interface.
var _ TPMEnroller = (*xkms.TPM2)(nil)

// enroller returns the configured TPM, or ErrTPMNotConfigured when this host
// has no TPM wired into the bridge.
func (b *Bridge) enroller() (TPMEnroller, error) {
	if b.tpm == nil {
		// A host that HAS a TPM we could not open is a fault an operator can
		// fix — most often permissions on the device node. Reporting it as
		// "no TPM configured" sends the phone to the wrong conclusion, so the
		// open failure is carried here and reported distinctly.
		if b.tpmOpenErr != nil {
			return nil, &pairingproto.SentinelCauseError{Sentinel: pairingproto.ErrTPMUnavailable, Cause: b.tpmOpenErr}
		}
		return nil, pairingproto.ErrTPMNotConfigured
	}
	return b.tpm, nil
}

// enrollmentTPM returns the TPM the enrollment methods answer from. A bridge
// that has both a TPM and an open error holds a TPM that opened without the
// store enrollment keeps its certificates in: it attests, and enrollment
// reports the error.
func (b *Bridge) enrollmentTPM() (TPMEnroller, error) {
	if b.tpm != nil && b.tpmOpenErr != nil {
		return nil, &pairingproto.SentinelCauseError{Sentinel: pairingproto.ErrTPMUnavailable, Cause: b.tpmOpenErr}
	}
	return b.enroller()
}

// authorizeHostTPM authorizes a remote.* enrollment request against the
// bridge's backend policy. Every enrollment operation is served by the one
// host TPM, whatever backend name the phone supplies, so the policy is always
// checked for BackendTPM2: checking the phone's name instead would let a
// policy that denies tpm2 but permits another backend reach the TPM. A
// request that names any backend other than tpm2 conflicts with the device
// that would serve it and is refused before the TPM is touched. An empty name
// means tpm2. The policy is checked first, so a denial of the host TPM is
// audited even when the request is refused for its backend name, and a denial
// that cannot be audited fails the request with the audit error. The returned
// name is the backend the request is served by.
func (b *Bridge) authorizeHostTPM(requested string) (string, error) {
	accessErr := b.checkBackendAccess(BackendTPM2)
	if accessErr != nil && !errors.Is(accessErr, pairingproto.ErrBridgeBackendDenied) {
		return "", accessErr
	}
	if requested != "" && requested != BackendTPM2 {
		b.logger.Warn("enrollment request names a backend other than the host TPM", "backend", requested)
		return "", &pairingproto.SentinelCauseError{
			Sentinel: pairingproto.ErrBridgeInvalidParams,
			Cause:    fmt.Errorf("enrollment is served by the %q backend, not %q", BackendTPM2, requested),
		}
	}
	if accessErr != nil {
		return "", accessErr
	}
	return BackendTPM2, nil
}

// tpmError wraps a TPM failure so that callers match both ErrTPMOperationFailed
// and the underlying cause, while the cause still reaches the phone in the
// JSON-RPC error message.
func tpmError(cause error) error {
	return &pairingproto.SentinelCauseError{Sentinel: pairingproto.ErrTPMOperationFailed, Cause: cause}
}

// logTPM records an enrollment operation to the audit log when one is
// configured. Every TCG enrollment operation is SeveritySecurity, so the
// caller must propagate a non-nil return and fail the request rather than
// proceed unaudited.
func (b *Bridge) logTPM(op audit.OperationType, method string, success bool, err error) error {
	if b.auditLogger == nil {
		return nil
	}
	return b.auditLogger.LogTPMOperation(op, success, err, map[string]any{
		"method":     method,
		"deviceId":   b.config.DeviceID,
		"deviceName": b.config.DeviceName,
	})
}

// handleGetTCGCSRIDevID handles remote.getTCGCSRIDevID - the phone, acting as
// the CA, asks this host to produce its TCG-CSR-IDEVID enrollment package.
//
// The returned CSR is the packed TCG structure defined in TCG "TPM 2.0 Keys for
// Device Identity and Attestation" section 13.1. It carries the EK certificate,
// the IAK public area with its creation ticket and certification, and the IDevID
// public area certified by the IAK.
func (b *Bridge) handleGetTCGCSRIDevID(_ context.Context, params json.RawMessage) (interface{}, error) {
	var p pairingproto.RemoteGetTCGCSRIDevIDParams
	if err := unmarshalParams(params, &p); err != nil {
		return nil, pairingproto.ErrBridgeInvalidParams
	}

	backend, err := b.authorizeHostTPM(p.Backend)
	if err != nil {
		return nil, err
	}

	tpm, err := b.enrollmentTPM()
	if err != nil {
		return nil, err
	}

	result, err := buildTCGCSRIDevID(tpm)
	if err != nil {
		b.logger.Error("TCG-CSR-IDEVID generation failed", "backend", backend, "error", err)
		if auditErr := b.logTPM(audit.OpDeviceAttested, pairingproto.MethodRemoteGetTCGCSRIDevID, false, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}

	b.logger.Info("TCG-CSR-IDEVID generated",
		"backend", backend,
		"csrLen", len(result.CSR),
		"platformModel", result.PlatformModel)
	if auditErr := b.logTPM(audit.OpDeviceAttested, pairingproto.MethodRemoteGetTCGCSRIDevID, true, nil); auditErr != nil {
		return nil, auditErr
	}

	return result, nil
}

// buildTCGCSRIDevID assembles the enrollment package from the TPM.
func buildTCGCSRIDevID(tpm TPMEnroller) (*pairingproto.RemoteGetTCGCSRIDevIDResult, error) {
	ekCert, err := tpm.EKCertificate()
	// A TPM with no EK certificate is refused with ATTESTATION_UNSUPPORTED
	// whether the SDK reports it as not found or returns no certificate: a
	// CSR without one is not one a CA can act on, and the phone must be able
	// to tell this TPM from one that failed. Any other error is a failure.
	if errors.Is(err, xkms.ErrTPMEndorsementCertNotFound) {
		return nil, tpmError(fmt.Errorf("%w: %w", pairingproto.ErrEKCertificateMissing, err))
	}
	if err != nil {
		return nil, tpmError(err)
	}
	if ekCert == nil {
		return nil, tpmError(pairingproto.ErrEKCertificateMissing)
	}

	iakAttrs, err := tpm.IAKAttributes()
	if err != nil {
		return nil, tpmError(err)
	}
	idevidAttrs, err := tpm.IDevIDAttributes()
	if err != nil {
		return nil, tpmError(err)
	}

	iakPublic, err := publicArea(iakAttrs)
	if err != nil {
		return nil, err
	}
	idevidPublic, err := publicArea(idevidAttrs)
	if err != nil {
		return nil, err
	}

	csr, err := tpm.CreateTCG_CSR_IDEVID(ekCert, iakAttrs, idevidAttrs)
	if err != nil {
		return nil, tpmError(err)
	}

	packed, err := xkms.PackIDevIDCSR(&csr)
	if err != nil {
		return nil, tpmError(err)
	}

	// The TPM's fixed properties supply the manufacturer identifier. Model and
	// serial come from the CSR itself, which already resolves them from the
	// platform configuration with SMBIOS fallback.
	props, err := tpm.FixedProperties()
	if err != nil {
		return nil, tpmError(err)
	}

	var manufacturer string
	if props != nil {
		manufacturer = props.Manufacturer
	}

	return &pairingproto.RemoteGetTCGCSRIDevIDResult{
		CSR:                  packed,
		EKCert:               ekCert.Raw,
		IAKPublicKey:         iakPublic,
		IDevIDPublicKey:      idevidPublic,
		PlatformManufacturer: manufacturer,
		PlatformModel:        string(csr.CsrContents.ProdModel),
		PlatformSerial:       string(csr.CsrContents.ProdSerial),
	}, nil
}

// publicArea returns the key's TPM2B_PUBLIC bytes, matching the encoding the
// TCG-CSR-IDEVID uses for AttestPub and SigningPub.
func publicArea(attrs *xkms.KeyAttributes) ([]byte, error) {
	if attrs == nil || attrs.TPMAttributes == nil {
		return nil, tpmError(pairingproto.ErrTPMKeyNotProvisioned)
	}
	pub := attrs.TPMAttributes.BPublic.Bytes()
	if len(pub) == 0 {
		return nil, tpmError(pairingproto.ErrTPMKeyNotProvisioned)
	}
	return pub, nil
}

// handleActivateCredential handles remote.activateCredential - the phone, as
// the CA, sends a TPM2_MakeCredential challenge and this host proves EK
// possession by decrypting it with TPM2_ActivateCredential.
func (b *Bridge) handleActivateCredential(_ context.Context, params json.RawMessage) (interface{}, error) {
	var p pairingproto.RemoteActivateCredentialParams
	if err := unmarshalParams(params, &p); err != nil {
		return nil, pairingproto.ErrBridgeInvalidParams
	}

	backend, err := b.authorizeHostTPM(p.Backend)
	if err != nil {
		return nil, err
	}

	tpm, err := b.enrollmentTPM()
	if err != nil {
		return nil, err
	}

	if len(p.CredentialBlob) == 0 || len(p.EncryptedSecret) == 0 {
		return nil, pairingproto.ErrBridgeInvalidParams
	}

	secret, err := tpm.ActivateCredential(p.CredentialBlob, p.EncryptedSecret)
	if err != nil {
		b.logger.Error("credential activation failed", "backend", backend, "error", err)
		if auditErr := b.logTPM(audit.OpDeviceAttested, pairingproto.MethodRemoteActivateCredential, false, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, tpmError(err)
	}

	b.logger.Info("credential activated", "backend", backend)
	if auditErr := b.logTPM(audit.OpDeviceAttested, pairingproto.MethodRemoteActivateCredential, true, nil); auditErr != nil {
		secure.Wipe(secret)
		return nil, auditErr
	}

	return &pairingproto.RemoteActivateCredentialResult{DecryptedSecret: secret}, nil
}

// handleGetAttestationQuote handles remote.getAttestationQuote - the phone, as
// the CA, requests a TPM2 quote over platform PCRs signed by the IAK.
//
// The quote is always taken in the IAK's own PCR bank; requesting a different
// bank would yield PCR values that do not hash to the digest inside the signed
// TPMS_ATTEST, so a mismatch is rejected rather than silently answered.
func (b *Bridge) handleGetAttestationQuote(_ context.Context, params json.RawMessage) (interface{}, error) {
	var p pairingproto.RemoteGetAttestationQuoteParams
	if err := unmarshalParams(params, &p); err != nil {
		return nil, pairingproto.ErrBridgeInvalidParams
	}

	backend, err := b.authorizeHostTPM(p.Backend)
	if err != nil {
		return nil, err
	}

	tpm, err := b.enrollmentTPM()
	if err != nil {
		return nil, err
	}

	pcrs, err := pcrSelection(p.PCRIndices)
	if err != nil {
		return nil, err
	}
	if len(p.Nonce) == 0 {
		return nil, pairingproto.ErrBridgeInvalidParams
	}

	requested := strings.ToLower(p.PCRBank)
	if requested == "" {
		requested = DefaultPCRBank
	}

	iakAttrs, err := tpm.IAKAttributes()
	if err != nil {
		return nil, tpmError(err)
	}
	if iakAttrs == nil || iakAttrs.TPMAttributes == nil {
		return nil, tpmError(pairingproto.ErrTPMKeyNotProvisioned)
	}
	signingBank, err := pcrBankName(iakAttrs.TPMAttributes.HashAlg)
	if err != nil {
		return nil, err
	}
	if requested != signingBank {
		b.logger.Warn("attestation quote PCR bank mismatch",
			"requested", requested,
			"attestationKeyBank", signingBank)
		return nil, pairingproto.ErrUnsupportedAlgorithm
	}

	quote, err := tpm.Quote(pcrs, p.Nonce)
	if err != nil {
		b.logger.Error("attestation quote failed", "backend", backend, "error", err)
		if auditErr := b.logTPM(audit.OpDeviceAttested, pairingproto.MethodRemoteGetAttestationQuote, false, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, tpmError(err)
	}

	values, err := pcrValues(quote.PCRs, signingBank)
	if err != nil {
		if auditErr := b.logTPM(audit.OpDeviceAttested, pairingproto.MethodRemoteGetAttestationQuote, false, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, err
	}

	b.logger.Info("attestation quote generated",
		"backend", backend,
		"pcrBank", signingBank,
		"pcrCount", len(values))
	if auditErr := b.logTPM(audit.OpDeviceAttested, pairingproto.MethodRemoteGetAttestationQuote, true, nil); auditErr != nil {
		return nil, auditErr
	}

	return &pairingproto.RemoteGetAttestationQuoteResult{
		Quoted:    quote.Quoted,
		Signature: quote.Signature,
		PCRValues: values,
		PCRBank:   signingBank,
		Nonce:     p.Nonce,
	}, nil
}

// handleStoreEnrollmentCerts handles remote.storeEnrollmentCerts - the phone,
// having signed the IDevID, hands the issued certificates back for storage.
//
// The IAK and IDevID certificates are provisioned into the TPM (NVRAM or the
// configured certificate store, per platform configuration). Any supplied
// intermediate chain is validated as parseable X.509 but is not persisted by
// the TPM, which stores only the two leaf certificates.
func (b *Bridge) handleStoreEnrollmentCerts(_ context.Context, params json.RawMessage) (interface{}, error) {
	var p pairingproto.RemoteStoreEnrollmentCertsParams
	if err := unmarshalParams(params, &p); err != nil {
		return nil, pairingproto.ErrBridgeInvalidParams
	}

	backend, err := b.authorizeHostTPM(p.Backend)
	if err != nil {
		return nil, err
	}

	tpm, err := b.enrollmentTPM()
	if err != nil {
		return nil, err
	}

	if len(p.IAKCert) == 0 || len(p.IDevIDCert) == 0 {
		return nil, pairingproto.ErrBridgeInvalidParams
	}

	iakCert, err := x509.ParseCertificate(p.IAKCert)
	if err != nil {
		b.logger.Error("IAK certificate parse failed", "error", err)
		return nil, pairingproto.ErrInvalidCertificate
	}
	idevidCert, err := x509.ParseCertificate(p.IDevIDCert)
	if err != nil {
		b.logger.Error("IDevID certificate parse failed", "error", err)
		return nil, pairingproto.ErrInvalidCertificate
	}
	for _, der := range p.Chain {
		if _, err := x509.ParseCertificate(der); err != nil {
			b.logger.Error("enrollment chain certificate parse failed", "error", err)
			return nil, pairingproto.ErrInvalidCertificate
		}
	}

	if err := installEnrollmentCertPair(tpm, iakCert, idevidCert); err != nil {
		b.logger.Error("enrollment certificate provisioning failed", "error", err)
		if auditErr := b.logTPM(audit.OpTPMProvisioned, pairingproto.MethodRemoteStoreEnrollmentCerts, false, err); auditErr != nil {
			return nil, auditErr
		}
		return nil, tpmError(err)
	}

	b.logger.Info("enrollment certificates stored",
		"backend", backend,
		"chainLen", len(p.Chain))
	if auditErr := b.logTPM(audit.OpTPMProvisioned, pairingproto.MethodRemoteStoreEnrollmentCerts, true, nil); auditErr != nil {
		return nil, auditErr
	}

	return &pairingproto.RemoteStoreEnrollmentCertsResult{
		Stored:                true,
		IAKCertFingerprint:    certFingerprint(iakCert),
		IDevIDCertFingerprint: certFingerprint(idevidCert),
	}, nil
}

// enrollmentPairMu lets one enrollment of this process store its pair after
// the other. It is not a field of Bridge, because every paired phone has a
// bridge of its own over the same TPM.
var enrollmentPairMu sync.Mutex

// pairWriteJournal is a TPM that journals its pair writes: WithEnrollmentJournal.
type pairWriteJournal interface {
	lockPairWrites() (unlock func(), err error)
	repairPairWrite() error
	beginPairWrite(prevIAK, prevIDevID, iakCert, idevidCert *x509.Certificate) error
	endPairWrite()
}

// installEnrollmentCertPair stores a pair when no other enrollment does, and
// after it has repaired a pair write that was cut off earlier.
func installEnrollmentCertPair(tpm TPMEnroller, iakCert, idevidCert *x509.Certificate) error {
	enrollmentPairMu.Lock()
	defer enrollmentPairMu.Unlock()

	if journal, ok := tpm.(pairWriteJournal); ok {
		unlock, err := journal.lockPairWrites()
		if err != nil {
			return err
		}
		defer unlock()
		if err := journal.repairPairWrite(); err != nil {
			return err
		}
	}
	return storeEnrollmentCertPair(tpm, iakCert, idevidCert)
}

// storeEnrollmentCertPair stores the IAK and IDevID certificates as a pair.
// The TPM has no transaction over its two certificate slots, so the pair
// already stored is read first and, when the IDevID write fails after the
// IAK write succeeded, the IAK slot is put back: the previous IAK
// certificate is re-stored, or the new one deleted when there was none
// before, and the IDevID slot is re-stored when it held one. A device is
// thus never left with a new IAK certificate beside an old IDevID one. A
// rollback that itself fails is joined to the error.
//
// A slot that cannot be read is not an empty one: its error is returned
// before the first write, because a rollback could not put back a
// certificate nobody has read. A TPM that is no enrollmentCertSlots has no
// rollback; the error of its failed IDevID write says so.
func storeEnrollmentCertPair(tpm TPMEnroller, iakCert, idevidCert *x509.Certificate) error {
	slots, ok := tpm.(enrollmentCertSlots)
	if !ok {
		if err := tpm.ProvisionIAKCert(nil, iakCert); err != nil {
			return fmt.Errorf("store the IAK certificate: %w", err)
		}
		if err := tpm.ProvisionIDevIDCert(nil, idevidCert); err != nil {
			return errors.Join(fmt.Errorf("store the IDevID certificate: %w", err), errNoEnrollmentRollback)
		}
		return nil
	}

	prevIAK, err := storedCert(slots.IAKCertificate)
	if err != nil {
		return fmt.Errorf("read the stored IAK certificate: %w", err)
	}
	prevIDevID, err := storedCert(slots.IDevIDCertificate)
	if err != nil {
		return fmt.Errorf("read the stored IDevID certificate: %w", err)
	}

	// The journal ends only when the slots are known to hold a pair: after a
	// failed IAK write or a failed rollback the next enrollment repairs them.
	journal, journaled := tpm.(pairWriteJournal)
	if journaled {
		if err := journal.beginPairWrite(prevIAK, prevIDevID, iakCert, idevidCert); err != nil {
			return err
		}
	}

	if err := tpm.ProvisionIAKCert(nil, iakCert); err != nil {
		return fmt.Errorf("store the IAK certificate: %w", err)
	}
	err = tpm.ProvisionIDevIDCert(nil, idevidCert)
	if err == nil {
		if journaled {
			journal.endPairWrite()
		}
		return nil
	}
	err = fmt.Errorf("store the IDevID certificate: %w", err)

	rolledBack := true
	var rollbackErr error
	if prevIAK != nil {
		rollbackErr = tpm.ProvisionIAKCert(nil, prevIAK)
	} else {
		rollbackErr = slots.DeleteIAKCertificate(nil)
	}
	if rollbackErr != nil {
		rolledBack = false
		err = errors.Join(err, fmt.Errorf("restore the previous IAK certificate: %w", rollbackErr))
	}
	if prevIDevID != nil {
		if restoreErr := tpm.ProvisionIDevIDCert(nil, prevIDevID); restoreErr != nil {
			rolledBack = false
			err = errors.Join(err, fmt.Errorf("restore the previous IDevID certificate: %w", restoreErr))
		}
	}
	if journaled && rolledBack {
		journal.endPairWrite()
	}
	return err
}

// storedCert reads one certificate slot. It returns nil and no error only
// when the library says the slot is empty: the certificate store has no
// entry, or the NV index the certificate would be in is not defined.
func storedCert(read func() (*x509.Certificate, error)) (*x509.Certificate, error) {
	cert, err := read()
	switch {
	case err == nil:
		return cert, nil
	case errors.Is(err, xkms.ErrTPMIAKCertNotFound),
		errors.Is(err, xkms.ErrTPMIDevIDCertNotFound),
		errors.Is(err, gotpm2.TPMRCHandle):
		return nil, nil
	default:
		return nil, err
	}
}

// certFingerprint returns the hex-encoded SHA-256 digest of a certificate's DER
// encoding.
func certFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// pcrSelection validates the requested PCR indices and converts them for the
// TPM quote call.
func pcrSelection(indices []int) ([]uint, error) {
	if len(indices) == 0 {
		return nil, pairingproto.ErrBridgeInvalidParams
	}
	pcrs := make([]uint, 0, len(indices))
	for _, idx := range indices {
		if idx < 0 || idx > maxPCRIndex {
			return nil, pairingproto.ErrBridgeInvalidParams
		}
		pcrs = append(pcrs, uint(idx))
	}
	return pcrs, nil
}

// pcrBankName maps a TPM hash algorithm to the lowercase PCR bank name used on
// the wire.
func pcrBankName(alg gotpm2.TPMIAlgHash) (string, error) {
	switch alg {
	case gotpm2.TPMAlgSHA1:
		return "sha1", nil
	case gotpm2.TPMAlgSHA256:
		return "sha256", nil
	case gotpm2.TPMAlgSHA384:
		return "sha384", nil
	case gotpm2.TPMAlgSHA512:
		return "sha512", nil
	default:
		return "", pairingproto.ErrUnsupportedAlgorithm
	}
}

// pcrValues decodes the gob-encoded PCR banks carried on a Quote and returns the
// values of the named bank keyed by PCR index.
func pcrValues(encoded []byte, bank string) (map[int][]byte, error) {
	banks, err := xkms.DecodePCRs(encoded)
	if err != nil {
		return nil, tpmError(err)
	}
	for _, candidate := range banks {
		if !strings.EqualFold(candidate.Algorithm, bank) {
			continue
		}
		values := make(map[int][]byte, len(candidate.PCRs))
		for _, pcr := range candidate.PCRs {
			values[int(pcr.ID)] = pcr.Value
		}
		return values, nil
	}
	return nil, tpmError(pairingproto.ErrPCRBankUnavailable)
}
